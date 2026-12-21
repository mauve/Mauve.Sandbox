# Validation methods and gaps

This editable ledger lists how each active requirement is checked. Add at
least one row for **every active requirement** in `docs/Requirements/`,
including requirements with automated tests. This file is yours to edit;
bundle updates do not overwrite it.

The ledger describes validation methods. It does not record that a test ran
or passed. Use test-run reports and the evidence matrix to review actual
outcomes. Follow the [installed Governance policy](../governance.md).

| Requirement | Validation method | Evidence or procedure | Owner | Validation targets | Prerequisites | Gap or waiver details |
| --- | --- | --- | --- | --- | --- | --- |
| FEAT-20-001 | portable automated | `LauncherIntegrationTests.Build_embedded_default_pin_is_the_deployed_runtime_launcher` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-001 | portable automated | `LauncherIntegrationTests.Default_pin_selects_the_runtime_launcher_for_the_runtime_identifier` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-001 | portable automated | `LauncherIntegrationTests.Launcher_with_a_mismatched_digest_is_never_executed` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-001 | portable automated | `LauncherIntegrationTests.Missing_default_pin_fails_closed` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-001 | portable automated | `LauncherIntegrationTests.Runtime_identifier_selects_the_glibc_or_musl_launcher` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-001 | portable automated | `ProtocolTests.Elf_validation_accepts_only_native_64_bit_executables` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-002 | portable automated | `ProtocolTests.Control_messages_are_framed_and_versioned` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-002 | portable automated | `ProtocolTests.Failures_decode_stage_errno_category_and_bounded_detail` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-002 | portable automated | `ProtocolTests.Only_ready_and_notify_messages_may_carry_a_descriptor` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-002 | portable automated | `ProtocolTests.Oversized_specs_are_rejected_before_spawn` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-002 | portable automated | `ProtocolTests.Spec_records_follow_the_launcher_order_and_layout` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-003 | portable automated | `SandboxBuilderTests.Build_requires_a_seccomp_policy` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-003 | portable automated | `SandboxBuilderTests.Paths_must_be_absolute_and_normalized` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-004 | environment-gated automated | `LauncherIntegrationTests.Rootless_sandbox_installs_subordinate_id_ranges_through_the_mapping_helpers` | Mauve.Sandbox maintainers | portable | Linux; unprivileged user namespaces; MAUVE_SANDBOX_ROOTLESS_TESTS=1 | Skipped, never passed, when the Rootless lane is unavailable. |
| FEAT-20-004 | environment-gated automated | `LauncherIntegrationTests.Rootless_trusted_host_clears_groups_before_permitting_group_changes` | Mauve.Sandbox maintainers | portable | Linux; subordinate IDs; unprivileged user namespaces; /usr/bin/setpriv; MAUVE_SANDBOX_ROOTLESS_TESTS=1 | Nested Local and cache admission are not covered. |
| FEAT-20-004 | environment-gated automated | `LauncherIntegrationTests.Rootless_sandbox_denies_group_changes_by_default` | Mauve.Sandbox maintainers | portable | Linux; unprivileged user namespaces; MAUVE_SANDBOX_ROOTLESS_TESTS=1 | Skipped, never passed, when the Rootless lane is unavailable. |
| FEAT-20-004 | environment-gated automated | `SandboxBuilderTests.Trusted_namespace_host_requires_a_multi_range_rootless_map` | Mauve.Sandbox maintainers | portable | Environment lane NonRoot | Skipped, never passed, when the NonRoot lane is unavailable. |
| FEAT-20-004 | environment-gated automated | `LauncherIntegrationTests.Rootless_sandbox_rejects_a_range_outside_the_subordinate_allocation` | Mauve.Sandbox maintainers | portable | Linux; unprivileged user namespaces; MAUVE_SANDBOX_ROOTLESS_TESTS=1 | Skipped, never passed, when the Rootless lane is unavailable. |
| FEAT-20-004 | environment-gated automated | `LauncherIntegrationTests.Rootless_sandbox_runs_a_workload_with_piped_output` | Mauve.Sandbox maintainers | portable | Linux; unprivileged user namespaces; MAUVE_SANDBOX_ROOTLESS_TESTS=1 | Skipped, never passed, when the Rootless lane is unavailable. |
| FEAT-20-004 | portable automated | `MappedUserNamespaceHelperTests.Numeric_subordinate_group_owner_is_the_account_uid` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-004 | portable automated | `SandboxBuilderTests.Build_rejects_missing_mandatory_namespaces_and_hostname_without_uts` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-004 | portable automated | `SandboxBuilderTests.Default_identity_matches_the_resolved_privilege` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-004 | portable automated | `SandboxBuilderTests.Network_namespace_follows_the_network_mode` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-004 | portable automated | `SandboxBuilderTests.Privilege_must_match_the_caller` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-004 | portable automated | `SandboxBuilderTests.Root_identity_requires_explicit_consent_and_a_mapping` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-004 | environment-gated automated | `SandboxBuilderTests.Rootless_accepts_the_caller_plus_subordinate_ranges_and_rejects_unsafe_maps` | Mauve.Sandbox maintainers | portable | Environment lane NonRoot | Skipped, never passed, when the NonRoot lane is unavailable. |
| FEAT-20-005 | environment-gated automated | `LauncherIntegrationTests.Descriptor_mounts_do_not_inherit_nested_mounts` | Mauve.Sandbox maintainers | portable | Environment lane DescriptorMountFixture | Skipped, never passed, when the DescriptorMountFixture lane is unavailable. |
| FEAT-20-005 | environment-gated automated | `LauncherIntegrationTests.Directory_handle_mount_fails_closed_for_rootless_launches` | Mauve.Sandbox maintainers | portable | Environment lane NonRoot | Skipped, never passed, when the NonRoot lane is unavailable. |
| FEAT-20-005 | portable automated | `LauncherIntegrationTests.Directory_handle_mount_rejects_a_regular_file_before_namespaces` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-005 | environment-gated automated | `LauncherIntegrationTests.Directory_handle_mount_survives_path_replacement_and_is_read_only` | Mauve.Sandbox maintainers | portable | Linux; root; MAUVE_SANDBOX_PRIVILEGED_TESTS=1 | Skipped, never passed, when the Privileged lane is unavailable. |
| FEAT-20-005 | environment-gated automated | `LauncherIntegrationTests.File_handle_mount_fails_closed_for_rootless_launches` | Mauve.Sandbox maintainers | portable | Environment lane NonRoot | Skipped, never passed, when the NonRoot lane is unavailable. |
| FEAT-20-005 | portable automated | `LauncherIntegrationTests.File_handle_mount_rejects_a_directory_before_namespaces` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-005 | environment-gated automated | `LauncherIntegrationTests.File_handle_mount_survives_path_replacement_and_is_read_only` | Mauve.Sandbox maintainers | portable | Linux; root; MAUVE_SANDBOX_PRIVILEGED_TESTS=1 | Skipped, never passed, when the Privileged lane is unavailable. |
| FEAT-20-005 | environment-gated automated | `LauncherIntegrationTests.Root_directory_handle_fails_closed_for_rootless_launches` | Mauve.Sandbox maintainers | portable | Environment lane NonRoot | Skipped, never passed, when the NonRoot lane is unavailable. |
| FEAT-20-005 | portable automated | `LauncherIntegrationTests.Root_directory_handle_rejects_a_regular_file_before_namespaces` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-005 | environment-gated automated | `LauncherIntegrationTests.Root_directory_handle_survives_path_replacement_and_applies_read_only` | Mauve.Sandbox maintainers | portable | Linux; root; MAUVE_SANDBOX_PRIVILEGED_TESTS=1 | Skipped, never passed, when the Privileged lane is unavailable. |
| FEAT-20-005 | environment-gated automated | `LauncherIntegrationTests.Rootless_bind_root_applies_mount_restrictions` | Mauve.Sandbox maintainers | portable | Linux; unprivileged user namespaces; MAUVE_SANDBOX_ROOTLESS_TESTS=1 | Skipped, never passed, when the Rootless lane is unavailable. |
| FEAT-20-005 | portable automated | `ProtocolTests.Directory_handle_mount_is_sent_by_descriptor_index` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-005 | portable automated | `ProtocolTests.File_handle_mount_is_sent_by_descriptor_index` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-005 | portable automated | `ProtocolTests.Root_directory_handle_is_sent_by_descriptor_index` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-005 | portable automated | `ProtocolTests.Root_file_system_options_serialize_as_rootfs_flags` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-005 | portable automated | `SandboxBuilderTests.Build_requires_a_root_file_system_in_create_mode` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-005 | portable automated | `SandboxBuilderTests.Directory_handle_mount_rejects_closed_handles_and_recursive_mounts` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-005 | portable automated | `SandboxBuilderTests.File_handle_mount_rejects_closed_handles_and_recursive_mounts` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-005 | portable automated | `SandboxBuilderTests.Mounts_cannot_target_the_root` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-005 | portable automated | `SandboxBuilderTests.Root_directory_handle_is_exclusive_and_must_remain_open` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-005 | portable automated | `SandboxBuilderTests.Root_file_system_accepts_bind_mount_restrictions` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-006 | portable automated | `ProtocolTests.Passed_descriptors_are_indexed_once_and_referenced_by_their_records` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-006 | portable automated | `SandboxBuilderTests.Descriptor_access_and_pipe_direction_are_validated` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-006 | portable automated | `SandboxBuilderTests.Descriptor_targets_are_bounded` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-006 | portable automated | `SandboxBuilderTests.Standard_descriptors_default_to_null_devices` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-007 | portable automated | `LauncherIntegrationTests.Policy_only_seccomp_export_needs_no_full_spec` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-007 | environment-gated automated | `LauncherIntegrationTests.Seccomp_errno_rules_apply_to_the_workload` | Mauve.Sandbox maintainers | portable | Linux; unprivileged user namespaces; MAUVE_SANDBOX_ROOTLESS_TESTS=1 | Skipped, never passed, when the Rootless lane is unavailable. |
| FEAT-20-007 | portable automated | `LauncherIntegrationTests.Seccomp_export_renders_the_policy_for_the_native_architecture` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-007 | portable automated | `LauncherIntegrationTests.Unknown_mandatory_syscalls_fail_closed_with_a_spec_failure` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-007 | portable automated | `ProtocolTests.Seccomp_rules_serialize_actions_predicates_and_names` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-007 | portable automated | `SandboxBuilderTests.Build_requires_an_unconditional_execve_allow_unless_the_default_allows` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-007 | portable automated | `SandboxBuilderTests.Seccomp_policy_bounds_are_enforced` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-008 | environment-gated automated | `LauncherIntegrationTests.Disposing_a_suspended_sandbox_aborts_without_exec` | Mauve.Sandbox maintainers | portable | Linux; unprivileged user namespaces; MAUVE_SANDBOX_ROOTLESS_TESTS=1 | Skipped, never passed, when the Rootless lane is unavailable. |
| FEAT-20-008 | portable automated | `ProtocolTests.Wait_status_decodes_exit_codes_signals_and_usage` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-009 | portable automated | `SandboxBuilderTests.Join_mode_rejects_create_only_settings` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-010 | portable automated | `LauncherIntegrationTests.Rejected_launches_are_counted_with_their_diagnostic_code` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-010 | environment-gated automated | `LauncherIntegrationTests.Seccomp_kill_rules_are_reported_as_seccomp_exits` | Mauve.Sandbox maintainers | portable | Linux; unprivileged user namespaces; MAUVE_SANDBOX_ROOTLESS_TESTS=1 | Skipped, never passed, when the Rootless lane is unavailable. |
| FEAT-20-011 | portable automated | `ProtocolTests.Diagnostic_catalogue_is_complete_and_stable` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-012 | portable automated | `SandboxBuilderTests.Environment_names_are_validated` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-013 | portable automated | `CgroupTests.Invalid_cgroup_names_are_rejected` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-013 | portable automated | `CgroupTests.Invalid_limits_and_options_are_rejected` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-013 | portable automated | `CgroupTests.Limit_writes_are_verified_against_page_rounded_values` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-013 | portable automated | `CgroupTests.Managed_cgroups_exclude_caller_cgroups` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-013 | environment-gated automated | `CgroupTests.Privileged_dispose_kills_and_drains_running_workloads` | Mauve.Sandbox maintainers | portable | Linux; root; MAUVE_SANDBOX_PRIVILEGED_TESTS=1 | Skipped, never passed, when the Privileged lane is unavailable. |
| FEAT-20-013 | environment-gated automated | `CgroupTests.Privileged_managed_cgroup_applies_limits_reports_usage_and_is_removed` | Mauve.Sandbox maintainers | portable | Linux; root; MAUVE_SANDBOX_PRIVILEGED_TESTS=1 | Skipped, never passed, when the Privileged lane is unavailable. |
| FEAT-20-013 | portable automated | `CgroupTests.Usage_is_read_from_cgroup_accounting_files` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-014 | portable automated | `LandlockTests.Landlock_records_carry_the_kernel_bits` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-014 | environment-gated automated | `LandlockTests.Landlock_restricts_writes_to_granted_paths` | Mauve.Sandbox maintainers | portable | Environment lane Landlock | Skipped, never passed, when the Landlock lane is unavailable. |
| FEAT-20-014 | environment-gated automated | `LandlockTests.Missing_required_landlock_paths_fail_the_launch` | Mauve.Sandbox maintainers | portable | Environment lane Landlock | Skipped, never passed, when the Landlock lane is unavailable. |
| FEAT-20-014 | environment-gated automated | `LandlockTests.Network_rules_fail_closed_or_deny_unlisted_ports` | Mauve.Sandbox maintainers | portable | Environment lane Bash | Skipped, never passed, when the Bash lane is unavailable. |
| FEAT-20-014 | portable automated | `LandlockTests.Required_abi_tracks_the_newest_handled_right` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-014 | portable automated | `LandlockTests.Rules_must_grant_only_handled_rights` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-015 | portable automated | `CgroupProgramTests.Standard_character_devices_allow_only_memory_devices` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-015 | portable automated | `CgroupProgramTests.Wildcard_device_rules_and_deny_all_behave_as_documented` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-015 | environment-gated automated | `CgroupTests.Privileged_device_policy_denies_unlisted_devices` | Mauve.Sandbox maintainers | portable | Linux; root; MAUVE_SANDBOX_PRIVILEGED_TESTS=1 | Skipped, never passed, when the Privileged lane is unavailable. |
| FEAT-20-015 | environment-gated automated | `CgroupTests.Rootless_sandboxes_cannot_request_ebpf_policies` | Mauve.Sandbox maintainers | portable | Environment lane NonRoot | Skipped, never passed, when the NonRoot lane is unavailable. |
| FEAT-20-016 | portable automated | `CgroupProgramTests.Default_deny_policies_allow_only_matching_rules_in_order` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-016 | portable automated | `CgroupProgramTests.Egress_rules_reject_mapped_networks_and_inverted_port_ranges` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-016 | portable automated | `CgroupProgramTests.Networks_split_into_host_order_words_and_masks` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-016 | portable automated | `CgroupProgramTests.Platform_denylist_blocks_link_local_and_wireserver` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-016 | portable automated | `CgroupProgramTests.The_largest_policies_stay_within_the_instruction_limit` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-016 | environment-gated automated | `CgroupTests.Privileged_egress_policy_denies_matching_connects_with_eperm` | Mauve.Sandbox maintainers | portable | Environment lane Bash | Skipped, never passed, when the Bash lane is unavailable. |
| FEAT-20-017 | portable automated | `LauncherIntegrationTests.Filesystem_directory_parameter_rejects_a_regular_file_before_namespaces` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-017 | environment-gated automated | `LauncherIntegrationTests.Filesystem_directory_parameters_fail_closed_for_rootless_launches` | Mauve.Sandbox maintainers | portable | Environment lane NonRoot | Skipped, never passed, when the NonRoot lane is unavailable. |
| FEAT-20-017 | environment-gated automated | `LauncherIntegrationTests.Filesystem_directory_parameters_survive_source_path_replacement` | Mauve.Sandbox maintainers | portable | Linux; root; MAUVE_SANDBOX_PRIVILEGED_TESTS=1 | Skipped, never passed, when the Privileged lane is unavailable. |
| FEAT-20-017 | portable automated | `LauncherIntegrationTests.Root_filesystem_directory_parameter_rejects_a_regular_file_before_namespaces` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-017 | environment-gated automated | `LauncherIntegrationTests.Root_filesystem_mount_accepts_directory_parameters` | Mauve.Sandbox maintainers | portable | Linux; root; MAUVE_SANDBOX_PRIVILEGED_TESTS=1 | Skipped, never passed, when the Privileged lane is unavailable. |
| FEAT-20-017 | environment-gated automated | `LauncherIntegrationTests.Rootless_overlay_root_mount_runs_a_workload` | Mauve.Sandbox maintainers | portable | Linux; unprivileged user namespaces; MAUVE_SANDBOX_ROOTLESS_TESTS=1 | Skipped, never passed, when the Rootless lane is unavailable. |
| FEAT-20-017 | portable automated | `ProtocolTests.Filesystem_directory_parameter_passes_a_descriptor_index` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-017 | portable automated | `ProtocolTests.Filesystem_mounts_serialize_parameters_in_order` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-017 | portable automated | `SandboxBuilderTests.Filesystem_directory_parameter_requires_a_valid_handle` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-017 | portable automated | `SandboxBuilderTests.Filesystem_mounts_validate_type_keys_parameters_and_root_exclusivity` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-018 | environment-gated automated | `LauncherIntegrationTests.Privileged_file_operations_create_device_and_chown` | Mauve.Sandbox maintainers | portable | Linux; root; MAUVE_SANDBOX_PRIVILEGED_TESTS=1 | Skipped, never passed, when the Privileged lane is unavailable. |
| FEAT-20-018 | environment-gated automated | `LauncherIntegrationTests.Rootless_file_operations_apply_bounded_batch` | Mauve.Sandbox maintainers | portable | Linux; unprivileged user namespaces; MAUVE_SANDBOX_ROOTLESS_TESTS=1 | Skipped, never passed, when the Rootless lane is unavailable. |
| FEAT-20-018 | environment-gated automated | `LauncherIntegrationTests.Rootless_file_operations_assign_mapped_subordinate_owners` | Mauve.Sandbox maintainers | portable | Linux; unprivileged user namespaces; MAUVE_SANDBOX_ROOTLESS_TESTS=1 | Skipped, never passed, when the Rootless lane is unavailable. |
| FEAT-20-018 | portable automated | `ProtocolTests.File_operation_batches_serialize_mode_directories_and_operations` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-018 | portable automated | `SandboxBuilderTests.File_operation_batches_validate_directories_paths_and_operations` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-019 | environment-gated automated | `LauncherIntegrationTests.Rootless_capture_cancels_pending_pipe_reads_and_closes_handles` | Mauve.Sandbox maintainers | portable | Linux; unprivileged user namespaces; MAUVE_SANDBOX_ROOTLESS_TESTS=1 | Skipped, never passed, when the Rootless lane is unavailable. |
| FEAT-20-019 | environment-gated automated | `LauncherIntegrationTests.Rootless_capture_drains_both_workload_pipes_after_the_limit` | Mauve.Sandbox maintainers | portable | Linux; unprivileged user namespaces; MAUVE_SANDBOX_ROOTLESS_TESTS=1 | Skipped, never passed, when the Rootless lane is unavailable. |
| FEAT-20-019 | environment-gated automated | `LauncherIntegrationTests.Rootless_capture_rejects_a_pipe_write_handle` | Mauve.Sandbox maintainers | portable | Linux; unprivileged user namespaces; MAUVE_SANDBOX_ROOTLESS_TESTS=1 | Skipped, never passed, when the Rootless lane is unavailable. |
| FEAT-20-019 | portable automated | `SandboxOutputCaptureTests.Capture_cancellation_stops_both_readers_without_returning_a_result` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-019 | portable automated | `SandboxOutputCaptureTests.Capture_keeps_both_streams_within_one_limit_and_drains_excess` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-019 | portable automated | `SandboxOutputCaptureTests.Capture_preserves_read_failure_when_a_cancellation_callback_fails` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-019 | portable automated | `SandboxOutputCaptureTests.Capture_propagates_read_failure_and_cancels_the_other_reader` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-019 | portable automated | `SandboxOutputCaptureTests.Capture_reads_both_streams_concurrently` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-019 | portable automated | `SandboxOutputCaptureTests.Capture_rejects_an_invalid_limit_or_shared_stream` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-019 | portable automated | `SandboxOutputCaptureTests.Capture_returns_complete_separate_streams_without_truncation` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-019 | environment-gated automated | `SandboxOutputCaptureTests.Pipe_capture_rejects_non_pipes_and_closes_transferred_handles` | Mauve.Sandbox maintainers | portable | Linux; unprivileged user namespaces; MAUVE_SANDBOX_ROOTLESS_TESTS=1 | Skipped, never passed, when the Rootless lane is unavailable. |
| FEAT-20-021 | portable automated | `SandboxOutputCaptureTests.Pipe_streaming_delivers_both_streams_and_completes_each_once` | Mauve.Sandbox maintainers |  | Linux; .NET |  |
| FEAT-20-021 | portable automated | `SandboxOutputCaptureTests.Pipe_streaming_propagates_sink_failure_and_closes_all_handles` | Mauve.Sandbox maintainers |  | Linux; .NET |  |
| FEAT-20-021 | portable automated | `SandboxOutputCaptureTests.Pipe_streaming_cancellation_closes_all_handles` | Mauve.Sandbox maintainers |  | Linux; .NET |  |
| FEAT-20-021 | portable automated | `SandboxOutputCaptureTests.Pipe_streaming_cancels_a_pending_sink_and_closes_both_handles` | Mauve.Sandbox maintainers |  | Linux; .NET |  |
| FEAT-20-021 | portable automated | `SandboxOutputCaptureTests.Pipe_streaming_snapshots_a_single_nonstandard_descriptor` | Mauve.Sandbox maintainers |  | Linux; .NET |  |
| FEAT-20-021 | portable automated | `SandboxOutputCaptureTests.Pipe_streaming_drains_multiple_arbitrary_descriptors_in_order` | Mauve.Sandbox maintainers |  | Linux; .NET |  |
| FEAT-20-021 | portable automated | `SandboxOutputCaptureTests.Pipe_streaming_rejects_invalid_selections_without_taking_ownership` | Mauve.Sandbox maintainers |  | Linux; .NET |  |
| FEAT-20-021 | portable automated | `SandboxOutputCaptureTests.Pipe_streaming_rejects_too_many_pipes_without_taking_ownership` | Mauve.Sandbox maintainers |  | Linux; .NET |  |
| FEAT-20-021 | portable automated | `SandboxOutputCaptureTests.Pipe_streaming_rejects_a_write_handle_and_closes_all_selected_handles` | Mauve.Sandbox maintainers |  | Linux; .NET |  |
| FEAT-20-021 | portable automated | `SandboxOutputCaptureTests.Pipe_streaming_propagates_completion_failure_and_closes_all_selected_handles` | Mauve.Sandbox maintainers |  | Linux; .NET |  |
| FEAT-20-021 | environment-gated automated | `LauncherIntegrationTests.Rootless_streaming_reports_selected_nonstandard_child_descriptors` | Mauve.Sandbox maintainers | portable | Linux; unprivileged user namespaces; MAUVE_SANDBOX_ROOTLESS_TESTS=1 | Skipped, never passed, when the Rootless lane is unavailable. |
| FEAT-20-020 | portable automated | `PerformanceTests.Ebpf_program_generation_stays_within_the_allocation_baseline` | Mauve.Sandbox maintainers |  | .NET 11 |  |
| FEAT-20-020 | environment-gated automated | `PerformanceTests.Rootless_start_to_exit_latency_stays_within_the_baseline` | Mauve.Sandbox maintainers | portable | Linux; unprivileged user namespaces; MAUVE_SANDBOX_ROOTLESS_TESTS=1 | Skipped, never passed, when the Rootless lane is unavailable. |
| FEAT-20-020 | portable automated | `PerformanceTests.Spec_serialization_stays_within_the_allocation_baseline` | Mauve.Sandbox maintainers |  | .NET 11 |  |


Use one row for each validation method. The method must be one of
**missing**, **manual**, **portable automated**,
**environment-gated automated**, or **waived**. List the applicable target
IDs, or leave the target cell empty when the method applies to every target
for that requirement.

Link to the test or procedure. Name any required environment or other
prerequisite. Keep run results separate from the planned method. A missing
or unavailable check is a gap, not a pass. A non-C# automated check must
link to a procedure file in this repository.

A waiver needs an approver, an owner, a reason, and an expiry. Record
`approver: Name; reason: Explanation; expiry: YYYY-MM-DD` in the final
column. A waiver accepts a gap; it does not turn the requirement into a
passing test.

The source declaration check validates the ledger but does not combine it
with test-run reports. The evidence matrix can combine the ledger with TRX,
manual, and procedure reports. It is report-only unless you run it with
`--verify`. See the
[Mauve.Governance validation-target guide](https://github.com/mauve/Mauve.Governance/blob/main/docs/validation-targets.md).
