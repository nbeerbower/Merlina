#!/usr/bin/env python3
"""
Tests for dataset config validation, secret redaction, and job recovery:
- Unknown/misspelled config fields are rejected instead of silently ignored
- Dataset configuration is required (no hardcoded default repo)
- Dataset source fields must match the selected source_type
- Pre-flight validation rejects dataset configs that can't resolve
- Secrets (hf_token, wandb_key) are redacted before persistence
- Jobs orphaned by a server restart are marked as failed
"""

import sys
import os
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from pydantic import ValidationError

from merlina import TrainingConfig, DatasetConfig, DatasetSource, redact_secrets
from src.job_manager import JobManager
from src.preflight_checks import PreflightValidator

VALID_DATASET = {
    "source": {"source_type": "huggingface", "repo_id": "test/dataset", "split": "train"},
    "format": {"format_type": "chatml"}
}


def expect_validation_error(description, **kwargs):
    try:
        TrainingConfig(**kwargs)
    except ValidationError:
        print(f"  ✅ {description}")
        return True
    print(f"  ❌ {description} — config was accepted but should have been rejected")
    return False


def test_dataset_required():
    print("\nTest: dataset configuration is required")
    return expect_validation_error(
        "TrainingConfig without dataset is rejected",
        output_name="test-model"
    )


def test_unknown_fields_rejected():
    print("\nTest: unknown fields are rejected (not silently ignored)")
    ok = expect_validation_error(
        "Unknown top-level field (dataset_name) is rejected",
        output_name="test-model",
        dataset=VALID_DATASET,
        dataset_name="some/other-dataset"
    )
    ok &= expect_validation_error(
        "Misspelled hyperparameter (num_train_epochs) is rejected",
        output_name="test-model",
        dataset=VALID_DATASET,
        num_train_epochs=5
    )
    ok &= expect_validation_error(
        "Unknown dataset source field is rejected",
        output_name="test-model",
        dataset={
            "source": {"source_type": "huggingface", "repo_id": "test/dataset", "bogus": 1},
            "format": {"format_type": "chatml"}
        }
    )
    return ok


def test_source_type_field_consistency():
    print("\nTest: dataset source fields must match source_type")
    ok = expect_validation_error(
        "huggingface source without repo_id is rejected",
        output_name="test-model",
        dataset={"source": {"source_type": "huggingface"}}
    )
    ok &= expect_validation_error(
        "huggingface source with empty repo_id is rejected",
        output_name="test-model",
        dataset={"source": {"source_type": "huggingface", "repo_id": "  "}}
    )
    ok &= expect_validation_error(
        "Invalid repo_id format is rejected",
        output_name="test-model",
        dataset={"source": {"source_type": "huggingface", "repo_id": "not a/valid repo"}}
    )
    ok &= expect_validation_error(
        "huggingface source carrying file_path is rejected",
        output_name="test-model",
        dataset={"source": {"source_type": "huggingface", "repo_id": "test/dataset", "file_path": "/tmp/x.json"}}
    )
    ok &= expect_validation_error(
        "local_file source without file_path is rejected",
        output_name="test-model",
        dataset={"source": {"source_type": "local_file"}}
    )
    ok &= expect_validation_error(
        "upload source without dataset_id is rejected",
        output_name="test-model",
        dataset={"source": {"source_type": "upload"}}
    )
    ok &= expect_validation_error(
        "Invalid source_type is rejected",
        output_name="test-model",
        dataset={"source": {"source_type": "diffusion"}}
    )

    # Valid configs must still pass
    config = TrainingConfig(output_name="test-model", dataset=VALID_DATASET)
    assert config.dataset.source.repo_id == "test/dataset"
    print("  ✅ Valid huggingface config is accepted")

    config = TrainingConfig(
        output_name="test-model",
        dataset={"source": {"source_type": "upload", "dataset_id": "upload_123"}}
    )
    assert config.dataset.source.dataset_id == "upload_123"
    print("  ✅ Valid upload config is accepted")
    return ok


def test_preflight_dataset_resolution():
    print("\nTest: pre-flight rejects dataset configs that can't resolve")
    ok = True

    # Uploaded dataset that no longer exists on the server
    config = TrainingConfig(
        output_name="test-model",
        dataset={"source": {"source_type": "upload", "dataset_id": "upload_gone"}}
    )
    validator = PreflightValidator()
    validator._check_dataset_config(config, uploaded_datasets={})
    if any("upload_gone" in e for e in validator.errors):
        print("  ✅ Missing uploaded dataset produces a validation error")
    else:
        print(f"  ❌ Expected error about missing upload, got: {validator.errors}")
        ok = False

    # Same dataset_id resolves when it exists
    validator = PreflightValidator()
    validator._check_dataset_config(config, uploaded_datasets={"upload_gone": (b"{}", "d.json")})
    if not validator.errors:
        print("  ✅ Existing uploaded dataset passes validation")
    else:
        print(f"  ❌ Unexpected errors: {validator.errors}")
        ok = False

    # Local file with unsupported extension and no explicit format
    with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as f:
        txt_path = f.name
    try:
        config = TrainingConfig(
            output_name="test-model",
            dataset={"source": {"source_type": "local_file", "file_path": txt_path}}
        )
        validator = PreflightValidator()
        validator._check_dataset_config(config)
        if any("infer" in e.lower() for e in validator.errors):
            print("  ✅ Uninferable local file format produces a validation error")
        else:
            print(f"  ❌ Expected format-inference error, got: {validator.errors}")
            ok = False
    finally:
        os.unlink(txt_path)

    return ok


def test_redact_secrets():
    print("\nTest: secrets are redacted before persistence")
    ok = True
    config = {"output_name": "m", "hf_token": "hf_secret", "wandb_key": "wb_secret", "beta": 0.1}

    masked = redact_secrets(config)
    if masked["hf_token"] == "***REDACTED***" and masked["wandb_key"] == "***REDACTED***":
        print("  ✅ Secrets are masked")
    else:
        print(f"  ❌ Secrets not masked: {masked}")
        ok = False

    dropped = redact_secrets(config, drop=True)
    if "hf_token" not in dropped and "wandb_key" not in dropped:
        print("  ✅ Secrets are dropped with drop=True")
    else:
        print(f"  ❌ Secrets not dropped: {dropped}")
        ok = False

    if config["hf_token"] == "hf_secret" and config["beta"] == 0.1 and masked["beta"] == 0.1:
        print("  ✅ Original config is untouched and other fields preserved")
    else:
        print("  ❌ Original config was modified or fields lost")
        ok = False

    return ok


def test_fail_interrupted_jobs():
    print("\nTest: jobs orphaned by a restart are marked failed")
    ok = True
    with tempfile.TemporaryDirectory() as tmpdir:
        manager = JobManager(db_path=os.path.join(tmpdir, "jobs.db"))

        manager.create_job("job_running", {"output_name": "a"})
        manager.update_job("job_running", status="training", progress=0.5)

        manager.create_job("job_queued", {"output_name": "b"})
        manager.update_job("job_queued", status="queued")

        manager.create_job("job_done", {"output_name": "c"})
        manager.update_job("job_done", status="completed", progress=1.0)

        count = manager.fail_interrupted_jobs()
        if count == 2:
            print("  ✅ Exactly the two active jobs were marked as interrupted")
        else:
            print(f"  ❌ Expected 2 interrupted jobs, got {count}")
            ok = False

        for job_id in ("job_running", "job_queued"):
            job = manager.get_job(job_id)
            if job.status == "failed" and job.error and "restart" in job.error:
                print(f"  ✅ {job_id} is failed with a restart error message")
            else:
                print(f"  ❌ {job_id} has status={job.status}, error={job.error}")
                ok = False

        job = manager.get_job("job_done")
        if job.status == "completed":
            print("  ✅ Completed job was left untouched")
        else:
            print(f"  ❌ Completed job status changed to {job.status}")
            ok = False

    return ok


if __name__ == "__main__":
    print("=" * 60)
    print("Dataset Config Validation & Job Recovery Tests")
    print("=" * 60)

    results = [
        test_dataset_required(),
        test_unknown_fields_rejected(),
        test_source_type_field_consistency(),
        test_preflight_dataset_resolution(),
        test_redact_secrets(),
        test_fail_interrupted_jobs(),
    ]

    print("\n" + "=" * 60)
    if all(results):
        print("🎉 All tests passed!")
        sys.exit(0)
    print("❌ Some tests failed")
    sys.exit(1)
