"""Read changed Terraform files and their previous contents from a local Git checkout."""

from .git import (
    ChangedFile,
    GitError,
    all_terraform_files,
    all_terragrunt_files,
    changed_terraform_files,
    changed_terragrunt_files,
    deleted_terraform_files,
    is_commit,
    merge_base,
    remote_url,
    repository_root,
    show_file,
)
from .local import (
    staged_deleted_terraform_files,
    staged_terraform_files,
    staged_terragrunt_files,
    uncommitted_deleted_terraform_files,
    uncommitted_terraform_files,
    uncommitted_terragrunt_files,
)
from .lockfile import changed_lock_files, staged_lock_files, uncommitted_lock_files
from .tfvars import (
    all_tfvars_files,
    changed_tfvars_files,
    is_tfvars,
    staged_tfvars_files,
    uncommitted_tfvars_files,
)

__all__ = [
    "ChangedFile",
    "GitError",
    "all_terraform_files",
    "all_terragrunt_files",
    "all_tfvars_files",
    "changed_lock_files",
    "changed_terraform_files",
    "changed_terragrunt_files",
    "changed_tfvars_files",
    "deleted_terraform_files",
    "is_commit",
    "is_tfvars",
    "merge_base",
    "remote_url",
    "repository_root",
    "show_file",
    "staged_deleted_terraform_files",
    "staged_lock_files",
    "staged_terraform_files",
    "staged_terragrunt_files",
    "staged_tfvars_files",
    "uncommitted_deleted_terraform_files",
    "uncommitted_lock_files",
    "uncommitted_terraform_files",
    "uncommitted_terragrunt_files",
    "uncommitted_tfvars_files",
]
