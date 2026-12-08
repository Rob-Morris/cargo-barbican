//! Library for Rust supply-chain hardening.
//!
//! Provides primitives the `cargo-barbican` binary composes into subcommands:
//! crates.io release-age checks, `Cargo.lock` diffing, policy assessment.
//!
//! See `docs/architecture/overview.md` in the repo root for the design brief.
pub mod advisory;
pub mod assessment;
pub mod cargo_config;
pub mod cargo_tool;
pub mod config;
pub mod crates_io;
pub mod deny_config;
pub mod inspect;
pub mod inventory;
pub mod ioc;
pub use reviewed_targets::append_ioc_record;
mod iso_date;
pub mod lockfile;
pub mod manifest;
pub mod metadata;
pub mod pick;
pub mod pin_check;
pub mod release_age;
pub mod review_record;
pub mod reviewed_targets;
pub mod rust_distribution;
pub mod scaffold;
pub mod sha256;
pub mod source_identity;
pub mod spec;
pub mod toolchain;
pub mod toolchain_admission;

pub use advisory::{
    AdvisoryAuditCompletenessFailure, AdvisoryAuditOutcome, AdvisoryDisposition, AdvisoryFinding,
    AdvisoryFindingDetails, AdvisoryFindingId, AdvisoryParseError, AdvisoryReconciliationReport,
    AdvisoryRemediation, AdvisoryRemediationBlocker, AdvisoryRemediationKind, AdvisorySourceStatus,
    CargoAuditAdvisoryReport, CargoDenyAdvisoryReport, CargoDenyNoAdvisoryDiagnostic,
    CargoDenySummaryCount, advisory_remediation, evaluate_advisory_audit, parse_cargo_audit_json,
    parse_cargo_deny_json_lines, reconcile_advisory_findings,
};
pub use assessment::{
    InspectionFailure, LockedChecksumDrift, NonCratesIoSourceChange,
    ReleaseAgeExceptionArtefactMismatch, ReleaseAgeViolation, RustAssessmentClassification,
    RustAssessmentFinding, RustAssessmentFindingCategory, RustAssessmentFindingSeverity,
    RustAssessmentReport, assess_rust_update_at,
};
pub use cargo_config::{
    CARGO_TOOLCHAIN_EXECUTABLE_CONTROLS, CargoConfigError, CargoToolchainExecutableControl,
    cargo_config_has_nextest_alias, cargo_config_lockfile_selection_key,
    cargo_config_source_override_key, cargo_config_toolchain_executable_control_key,
};
pub use config::append_tool_exception_record;
pub use config::{
    AdvisoryDelegatesConfig, BarbicanConfig, CargoDenyCheck, CargoDenyDelegatesConfig,
    CargoDenyLicensesPosture, ConfigLoadError, DEFAULT_CARGO_DENY_CHECKS, DelegatesConfig,
    HighScrutinyConfig, LockfileAdvisoryScanner, MAXIMUM_RELEASE_AGE_MINIMUM_DAYS, NextestVersion,
    ReleaseAgeConfig, TestRunner, UnmanagedDelegatedPolicyMode, VerifyConfig,
};
pub use crates_io::{
    CrateRelease, CratesIoClient, CratesIoClientError, VersionInfo, parse_version_response_body,
    parse_versions_response_body,
};
pub use deny_config::{
    CargoDenyRuntimeConfigError, advisory_ignores_from_toml, deny_toml_declares_licenses_policy,
    generate_cargo_deny_runtime_config,
};
pub use inspect::{
    CrateVcsInfo, IocHit, RustInspectReport, inspect_published_crate_at,
    inspect_published_crate_at_with_ioc_budget,
};
pub use inventory::{
    INVENTORY_ADVISORY_SOON_TO_EXPIRE_DAYS, Inventory, InventoryAdvisoryException,
    InventoryAdvisoryExceptionStatus, InventoryCoverageFloor, InventoryDeclaredSurface,
    InventoryDirectDependency, InventoryDirectRequirements, InventoryGap, InventoryGraphFacts,
    InventoryLiveSurface, InventoryNonCratesIoSource, InventoryObservedSurface,
    InventoryReadinessSummary, InventoryResolvedCrate, InventoryReviewedFamily, InventoryRollup,
    ReviewRecordFact, WorkspacePackageIdentity, build_inventory, build_inventory_graph_facts,
    observe_inventory_surfaces,
};
pub use iso_date::{IsoDateError, format_iso_date, parse_iso_date};
pub use lockfile::{
    CRATES_IO_SOURCE, InventoryLockSnapshot, InventoryLockfile, LockedChecksumChange,
    LockedDependency, LockedPackage, Lockfile, LockfileError, added_crates_io_specs,
    changed_crates_io_checksums, parse_inventory_lockfile, parse_lockfile,
};
pub use manifest::{
    CargoDependencySourceKind, CargoManifestDependency, CargoManifestDirectRequirement,
    CargoManifestError, CargoManifestPackage, WorkspaceManifestMembership, WorkspaceRootDirective,
    classify_workspace_manifest_membership, parse_manifest_dependencies,
    parse_manifest_direct_requirements, parse_manifest_package_identity,
    parse_manifest_patched_crate_names, parse_workspace_dependency_requirements,
    parse_workspace_excluded_manifest_paths, parse_workspace_member_glob_roots,
    parse_workspace_member_manifest_paths, parse_workspace_package_version,
    parse_workspace_root_directive, resolve_workspace_requirements,
};
pub use metadata::{
    CargoMetadata, CargoMetadataError, MetadataDependencyPath, MetadataDirectDependency,
    MetadataPackageSurfaces, MetadataRequirementEdge, default_member_doctest_packages,
    package_surfaces, package_surfaces_for_identity, parse_cargo_metadata, requirement_edges_onto,
    select_package_id, shortest_workspace_dependency_path, validate_comparison_graph,
    workspace_direct_dependencies,
};
pub use pick::{
    PickError, PickExcludedVersion, PickExclusionReason, PickSelection, PickSpec, PickSpecError,
    parse_pick_spec, pick_version,
};
pub use pin_check::{
    ObservedDirectDependency, PatchedReviewedCrate, ReviewedAdvisoryExceptionBinding,
    ReviewedDirectDependencyCheck, ReviewedGitIssue, ReviewedResolvedDependencyCheck,
    RustReviewedFamilyReport, RustReviewedTargetsReport, check_reviewed_rust_targets,
    patched_reviewed_crates,
};
pub use release_age::{
    ReleaseAgeGateVerdict, ReleaseAgeOutcome, ReleaseAgeReport, check_release_age_at,
    classify_release_age_gate, evaluate_release_age, format_age,
};
pub use review_record::{
    REVIEW_RECORD_SCAFFOLD_MARKER, ReviewRecordStatus, classify_review_record,
};
pub use reviewed_targets::addition::{
    FamilyAdditionError, FamilyAdditionMember, FamilyAdditionPlan, plan_family_addition,
};
pub use reviewed_targets::refresh::{
    PinRefreshChange, PinRefreshError, PinRefreshPlan, compose_refresh_record,
    drifted_registry_targets, plan_pin_refresh,
};
pub use reviewed_targets::{
    ExecutionSurfaceKind, ReviewedAdvisoryException, ReviewedDirectTarget,
    ReviewedExecutionSurfaceAllowance, ReviewedReleaseAgeException, ReviewedResolvedSource,
    ReviewedResolvedTarget, ReviewedRustFamily, ReviewedTargets, ReviewedTargetsError,
    RustSecAdvisoryId, RustSecAdvisoryIdError, parse_reviewed_targets_toml,
};
pub use scaffold::{
    PIN_EXCEPTION_DEFAULT_REVIEW_DAYS, PinAddPlan, PinAddRejection, PinAddTarget,
    PinAddTargetError, PinExceptionAdvisory, PinExceptionPlan, PinExceptionRejection,
    compose_pin_family_stub, compose_pin_review_record, parse_pin_add_target,
    pin_exception_default_review_by, pin_family_name, pin_review_record_path, plan_pin_add,
    plan_pin_exception,
};
pub use sha256::{Sha256Digest, Sha256DigestError};
pub use source_identity::{
    GitSourceError, GitSourceIdentity, ResolvedPackageIdentity, is_source_spec_input,
    source_diagnostic,
};
pub use spec::{
    ExactCrateSpec, ExactCrateSpecError, ExactVersionRequirementError,
    is_native_sys_execution_surface, parse_exact_version_requirement,
};
pub use time::{Date, OffsetDateTime};
pub use toolchain::{
    ExactRustToolchainChannel, RustToolchainConformance, RustToolchainError,
    evaluate_rust_toolchain_conformance, parse_rust_toolchain_toml,
};

pub mod tool_inputs;
