# Acceptance: what is tested, and where

These are the acceptance scenarios, the source of truth for what must happen when a sensor fails and
recovers, with the tests that check them and an honest list of what no test covers. A change to alerting
behaviour arrives with its scenario test. Test names are given as `file` and function or test title.

Three layers do the checking:

- **Engine** (`crates/probeward-engine/tests/`): the alerting rules with a scripted clock and scripted poll
  results. Fast and exhaustive; no network, no database.
- **Runtime** (`crates/probeward-server/tests/runtime/`, `tests/notify/`): the real server with its runtime,
  real PostgreSQL (a fresh database per test), local targets, webhook receivers and a mail catcher.
- **Browser** (`ui/e2e/1*.spec.ts`): the built UI and the `probeward serve` binary with its runtime, driven by
  Playwright against a local web and TCP target, a webhook receiver and Mailpit. Run with `pnpm exec playwright
  test` in `ui/`.

## Acceptance scenarios

| Scenario | Engine | Runtime | Browser |
| :--- | :--- | :--- | :--- |
| A service fails twice with failure count two, then recovers: the first failure is visible, the second opens one incident and one opening notification, the first good scan closes it with one recovery | `acceptance.rs` `a_service_fails_twice_with_failure_count_two_then_recovers` | `incidents.rs` `fails_twice_then_recovers_with_one_page_each_way`; `incidents.rs` `status_events_follow_the_failure_count_and_stay_quiet_while_nothing_moves` | `11-first-alert.spec.ts` "a stopped web service pages once, is acknowledged, and recovers once": "1 failed poll in a row" with no incident, then the incident, exactly one opened and one recovered webhook, both schema-valid and signed |
| A device's master check fails: one page for the device, its other sensors suppressed with a recorded reason | `acceptance.rs` `a_devices_master_check_fails` | `incidents.rs` `a_failing_master_check_pages_once_and_suppresses_its_siblings` | not covered |
| A designated switch check fails and two downstream checks also fail: one page for the switch, the affected checks and the reason recorded; after recovery they are polled again and a persistent independent failure pages after its own count | `acceptance.rs` `a_designated_switch_check_fails_and_two_downstream_checks_also_fail`; `switch_incident_lists_the_checks_suppressed_under_it` | `collection.rs` `a_dependency_added_while_running_suppresses_the_dependent` (suppression only) | not covered |
| Two unrelated devices share a group and one fails: the other keeps polling and can page | `acceptance.rs` `two_unrelated_devices_share_a_group_and_one_fails` | not covered separately | not covered |
| The webhook receiver is unavailable: failed delivery and retry status shown apart from sensor health, retries reuse the event id, exhausted retries stay visible | `acceptance.rs` `each_notification_event_has_its_own_event_id_emitted_once` | `outages.rs` `a_receiver_that_is_down_is_retried_with_one_event_id_and_stays_visible_when_exhausted`; `a_permanent_refusal_is_not_retried`; `delivery.rs` `back_off_grows_exponentially_and_attempts_are_bounded` | delivery rows on the incident page in `11-first-alert.spec.ts` (successful deliveries only); a down receiver is not driven through the browser |
| A switch fails and many incidents open, or many recover: an email, Telegram, Discord, Slack or Teams destination gets one message that counts and lists them (at most 50, within the channel's limit, `SIMULATED` kept on simulated ones) instead of one each, while a few stay separate, `group_above: 0` never groups and a webhook in the same rule still gets one request per event; every event keeps its own delivery marked with its group, a failed group is retried and stays visible as a group, and a restart or a dead worker loses and repeats nothing | not covered (the engine only produces the events) | `grouping.rs` `eight_incidents_become_one_email_and_a_webhook_in_the_same_rule_still_gets_eight`; `a_few_incidents_stay_separate_emails`; `group_above_decides_and_zero_never_groups`; `a_grouped_send_that_fails_is_retried_as_a_group_and_stays_visible_when_exhausted`; `a_restart_while_the_burst_is_gathered_sends_one_message`; `a_group_claimed_by_a_worker_that_died_is_taken_over_whole_and_sent_once`; `telegram_gets_one_message_that_is_marked_simulated_and_the_token_never_leaks`; `discord_gets_one_message_within_its_limit_with_the_rest_counted`; `slack_gets_one_message_in_blocks_that_links_every_incident`; `one_email_through_smtp_lists_every_incident`; `the_setting_is_validated_and_kept`; store: `db/notifications.rs` `a_burst_is_held_for_the_gather_time_then_claimed_as_one_group`, `a_group_is_retried_whole_and_an_expired_lease_returns_the_whole_group`; renderings: `render/group.rs` unit tests | the destination form's "Group above" field and "Sent in a group of N" are not driven through the browser |
| A Slack destination is paged through an incoming webhook: the opening, recovery, simulated and test messages carry the summary, the device and sensor, the status and a link to the incident in blocks within Slack's limits (`SIMULATED` and `TEST` marked), a burst goes out as one message, a 429 is retried no sooner than its `Retry-After`, a refusal is shown, retries end in a visible exhausted delivery, and the webhook URL is in no message, error, API response, timeline entry, export or log | not covered (the engine only produces the events) | `channels.rs` `slack_gets_blocks_waits_as_long_as_a_rate_limit_says_and_its_url_never_leaks`; `slack_gives_up_after_the_last_attempt_and_stays_visible`; `grouping.rs` `slack_gets_one_message_in_blocks_that_links_every_incident`; `runtime/leaks.rs` `no_secret_reaches_payloads_renderings_timeline_events_rows_or_logs`; `api/config_files.rs` `the_rich_tree_exports_and_every_kind_is_covered`; renderings and limits: `render.rs` and `render/group.rs` `slack_*` unit tests; form: `DestinationDialog.test.ts` "DestinationDialog for Slack" | not covered: the Slack form is not driven through the browser and no test posts to Slack itself |
| A Microsoft Teams destination posts each opening, reminder and recovery to its channel through the workflow webhook as an Adaptive Card (summary, device, sensor, status, a button that opens the incident; never the retired Office 365 connector card), groups a burst into one card within the 28 KB card limit with the rest counted, keeps `SIMULATED` on simulated incidents, waits as long as a 429's `Retry-After` asks, retries until it gives up and stays visible under delivery status, and its workflow URL never appears in a card, a stored error, the timeline, an API response, the audit log, an export or a log line | not covered (the engine only produces the events) | `teams.rs` `one_notification_is_one_adaptive_card_with_a_button_to_the_incident`; `a_burst_is_one_card_within_the_size_limit_with_the_rest_counted`; `a_rate_limited_card_waits_as_long_as_the_receiver_asks_and_is_sent_again`; `a_card_that_keeps_failing_is_exhausted_and_stays_visible`; `leaks.rs` `no_secret_reaches_payloads_renderings_timeline_events_rows_or_logs`; `config_files.rs` `the_rich_tree_exports_and_every_kind_is_covered`; card: `render/teams.rs` unit tests | the destination form is checked by `DestinationDialog.test.ts`, not driven through the browser against a receiver |
| A credential stops working during polling: a visible collection failure, no silent change of protocol | `acceptance.rs` `a_credential_stops_working_during_polling` | `collection.rs` `a_credential_that_stops_working_is_a_visible_collection_failure`; `a_missing_or_wrong_kind_credential_is_a_configuration_failure` | a refused connection shown as "Collection failure" with health kept, in `11-first-alert.spec.ts` (not a credential failure) |
| Notify rules changed while an incident is open: a destination no longer named (including an override to notify nobody, or a destination that no longer opts in to warnings) gets no further repeats and no recovery, also after a restart; a destination added is not told about the incident already open | `alerting.rs` `notifying_nobody_while_an_incident_is_open_stops_its_repeats_and_recovery`; `a_removed_destination_stops_hearing_and_an_added_one_waits_for_the_next_incident`; `a_warning_incident_stops_paging_a_destination_that_no_longer_opts_in`; `a_restart_applies_notify_rules_changed_during_the_downtime` | not covered | not covered |
| A ping sensor gains the jitter channel with a warning-only default limit: high jitter shows as a warning and pages nobody unless a destination opts in to warnings; a poll that has no jitter (one reply of several) is not held against the sensor | `alerting.rs` `high_ping_jitter_is_a_warning_that_pages_nobody_by_default`; `a_poll_without_the_jitter_channel_is_not_held_against_the_sensor` | not covered | not covered |

## Dependencies and settling

The rules are in [dependencies and settling](dependencies-and-settling.md). Engine tests are in
`crates/probeward-engine/tests/cause_window.rs` and `settling.rs`; the runtime test is in
`crates/probeward-server/tests/runtime/settling.rs`.

| Behaviour | Engine | Runtime and API | Browser |
| :--- | :--- | :--- | :--- |
| A master check that never answers does not suppress its siblings: both page after their own counts, and the timeline says why | `a_master_check_that_never_answers_does_not_suppress_its_siblings` | not covered separately | not covered |
| A switch that has been down for an hour does not silence a server that starts failing now; it pages after its own count without waiting to verify the switch | `a_failure_long_after_the_switch_went_down_pages` | not covered separately | not covered |
| A failure that began within 15 minutes of the switch going down is suppressed, and stays suppressed for hours of the same outage | `a_failure_within_the_window_is_suppressed_and_stays_suppressed` | not covered separately | not covered |
| A restart keeps those suppressions and the time the switch last answered; a snapshot from before the cause window loads | `a_restart_keeps_suppressions_and_the_time_the_switch_last_answered`; `a_snapshot_from_before_the_cause_window_still_loads` | not covered | not covered |
| A suppression that is tracked inside a maintenance window still holds after it, although the failure counts restart | `a_group_window_covers_a_device_whose_master_check_fails`; `a_failing_parent_in_maintenance_still_suppresses_its_dependants` (`maintenance.rs`; their dependencies now answer first); runtime `incidents.rs` `a_failing_master_check_pages_once_and_suppresses_its_siblings` and `collection.rs` `a_dependency_added_while_running_suppresses_the_dependent` likewise | not covered | not covered |
| With a settling time, a failure that outlasts a recovery upstream pages once when settling ends, never before, with the reason on the timeline; with no settling time it pages at once | `a_failure_that_outlasts_the_switch_pages_once_when_settling_ends`; `without_settling_the_failure_pages_straight_away` | not covered separately | not covered |
| The master check is never held | `the_master_check_is_never_held` | not covered | not covered |
| A restart reported by the uptime sensor holds a new incident on the same device, and the uptime sensor itself is not held | `a_restart_reported_by_the_uptime_sensor_holds_a_new_incident_on_the_device` | `settling.rs` `the_settling_time_of_a_group_and_the_restart_channel_reach_the_engine` | not covered |
| A restart of Probeward during settling keeps the hold, says it once and pages once | `a_restart_of_the_engine_mid_settling_keeps_the_hold_and_pages_once` | not covered | not covered |
| Settling that ends inside a maintenance window pages after the window, once; a simulated error is never held; the engine asks to be woken when settling ends | `settling_that_ends_during_maintenance_pages_after_the_window`; `a_simulated_error_is_never_held`; `settling_ends_at_a_wakeup_the_engine_asks_for` | not covered | not covered |
| The setting is range checked, exported and imported, and shown with its source | not applicable | `settling.rs`; `api/config_files.rs` (round trip); `api/config_schema.rs` | `inherit.test.ts` (settings form) |

Related checks the scenarios rely on:

- Simulated errors are labelled SIMULATED end to end: `incidents.rs` `a_simulated_error_is_marked_simulated_end_to_end`;
  `12-controls.spec.ts` (sensor page, alarms list and a webhook whose summary starts with SIMULATED).
- No page is lost or repeated across a restart or a database outage: `incidents.rs`
  `a_restart_mid_incident_does_not_page_again_and_keeps_the_acknowledgement`; `outages.rs`
  `a_database_outage_loses_no_incident_or_notification`; `crash.rs`
  `a_crash_while_the_journal_is_held_back_does_not_lose_the_page`.
- Webhook payloads match `docs/webhook-payload.schema.json` and carry a valid signature: `channels.rs`
  `webhooks_carry_stable_ids_a_valid_signature_and_schema_valid_bodies`; every webhook in `10-onboarding`,
  `11-first-alert` and `12-controls` is validated against the schema in the browser suite too.
- Credentials never leak: `api/leaks.rs` `secrets_appear_nowhere_outside_the_vault`; `runtime/leaks.rs`
  `no_secret_reaches_payloads_renderings_timeline_events_rows_or_logs`.
- The heartbeat is withheld when Probeward cannot alert, and its URL never shown in full: `system.rs`
  `the_heartbeat_is_sent_only_while_the_core_can_alert`; `the_heartbeat_url_is_never_logged_or_shown_in_full`.
- The UI shows a status change before the database row is written: `collection.rs`
  `the_api_shows_a_change_before_the_status_row_is_written`; `10-onboarding.spec.ts` "a web check added by hand
  reports live, without a reload".

## Schedules and maintenance windows

The rules are in [schedules and maintenance](schedules-and-maintenance.md). Engine tests are in
`crates/probeward-engine/tests/maintenance.rs` unless named otherwise; runtime tests in
`crates/probeward-server/tests/runtime/calendars.rs`.

| Behaviour | Engine | Runtime and API | Browser |
| :--- | :--- | :--- | :--- |
| A window opening on a failing sensor before its count is reached: no incident, no page; after the window a persistent failure pages after its own count, never as a burst | `failing_sensor_enters_maintenance_before_its_count_is_reached`; `a_window_ending_while_still_failing_pages_after_the_failure_count` | `a_window_keeps_a_failing_sensor_quiet_until_it_is_ended_early` | `17-maintenance.spec.ts`: the Maintenance handling appears on every sensor of the device and goes when the window is ended |
| An open incident entering a window holds its reminders; a recovery inside closes it without a notification | `an_open_incident_entering_maintenance_holds_its_repeats_and_resumes_after`; `recovery_inside_a_window_closes_quietly` | not covered separately | not covered |
| Overlapping windows, windows on a group, dependencies, pause, acknowledgement and simulation during a window | `overlapping_windows_hand_over_without_a_gap`; `a_group_window_covers_a_device_whose_master_check_fails`; `a_failing_parent_in_maintenance_still_suppresses_its_dependants`; `a_parent_in_a_stop_polling_window_does_not_suppress_its_dependants`; `a_manual_pause_overlapping_a_window`; `acknowledge_during_a_window`; `a_simulated_error_during_a_window_is_still_simulated_and_still_held` | not covered | not covered |
| Stop polling, end early and extend | `a_stop_polling_window_halts_polls_and_polls_at_the_end`; `ending_a_window_early_and_extending_it_take_effect_at_once` | `api/calendars.rs` `operators_run_maintenance_windows_on_the_injected_clock` | End now from the device page in `17-maintenance.spec.ts` |
| Weekly and monthly windows, the last day of a short month | `a_monthly_window_opens_on_its_day`; unit tests in `src/calendar.rs` | `api/calendars.rs` (upcoming occurrences) | not covered |
| Outside the monitoring schedule nothing is polled or paged; a poll in flight is dropped; an open incident does not repeat; a sensor can opt out with "Always" | `outside_the_monitoring_schedule_nothing_is_polled_and_nothing_pages`; `the_monitoring_schedule_closes_while_a_poll_is_in_flight`; `an_open_incident_outside_the_monitoring_schedule_does_not_repeat`; `a_sensor_can_opt_out_of_an_inherited_schedule` | `outside_its_monitoring_schedule_a_sensor_is_not_polled` | `17-maintenance.spec.ts`: a schedule created in Settings and attached to the device shows Outside schedule on its sensors, and resetting to inherit removes it |
| A notification schedule holds a destination and tells it once, marked delayed, when it opens; an incident over before it opens never reaches it; a window still wins | `a_notification_schedule_opening_on_an_open_incident_notifies_once_marked_delayed`; `an_incident_that_opens_and_recovers_outside_the_schedule_is_not_sent_there`; `a_notification_schedule_does_not_bypass_a_window` | `a_closed_notification_schedule_delays_the_page_until_it_opens` (payload validated against the schema) | not covered |
| The daylight saving rule in two zones | `dst_spring_forward_opens_at_the_end_of_the_gap`; `dst_fall_back_uses_the_first_occurrence`; `dst_a_window_lasts_its_elapsed_duration` (Europe/Sarajevo and America/New_York) | not covered | not covered |
| A restart mid-window, after a window ended during downtime, and with destinations still waiting; old snapshots load | `a_restart_mid_window_neither_pages_nor_loses_the_window`; `a_restart_after_a_window_ended_during_downtime_polls_before_deciding`; `a_restart_keeps_waiting_and_delayed_destinations`; `a_snapshot_from_before_schedules_still_loads` | `a_restart_mid_window_neither_pages_nor_loses_the_window` | not covered |
| Remote probes: halted sensors are not polled while cut off, replayed samples from a window page nothing, a halted sensor waits on its probe | `probe_maintenance.rs` `halted_spans_cover_the_closed_schedule_and_stop_polling_windows_up_the_tree`; `a_sensor_outside_its_schedule_is_not_polled_on_reconnect_and_never_pages_for_the_loss`; `a_schedule_opening_while_the_probe_is_away_leaves_the_sensor_waiting_on_the_probe`; `failures_replayed_from_inside_a_maintenance_window_are_history_only`; agent unit test `offline_slots_skip_halted_spans` | `runtime/probes.rs` `a_sensor_outside_its_monitoring_schedule_is_not_polled_by_its_probe_while_cut_off`; `failures_the_probe_buffered_inside_a_window_are_replayed_as_history_and_page_nothing` | not covered |
| A window on the probe quiets its own incident and opens it once if the probe is still away after; notification schedules hold probe incidents | `probe_maintenance.rs` `a_probe_lost_inside_its_window_and_back_before_the_end_never_opens_or_notifies`; `a_probe_still_away_when_its_window_ends_opens_once_then_and_repeats_from_there`; `a_window_starting_on_an_open_probe_incident_holds_its_repeats_and_closes_it_quietly`; `an_open_probe_incident_resumes_repeats_from_the_end_of_the_window`; `a_restart_keeps_a_held_probe_loss_and_a_window_that_ended_during_downtime_opens_once`; `a_probe_incident_waits_for_a_closed_notification_schedule_and_is_told_late_once`; `a_probe_back_before_the_notification_schedule_opens_is_never_told_to_the_waiting_destination` | `runtime/probes.rs` `a_window_on_the_probe_stops_its_own_polling_and_pages_only_if_it_is_still_away_after` | not covered |
| Roles, audit and refusal of a schedule in use | `removing_a_schedule_still_in_use_is_refused` | `api/calendars.rs` `admins_edit_schedules_and_operators_attach_them`, `notification_rules_name_a_schedule`; `api/audit_coverage.rs`; store tests in `probeward-store/tests/db/calendars.rs` | `17-maintenance.spec.ts` checks the audit log |

## Receivers

SNMP trap and syslog sensors count what a device sent to the probe. The design is in [receivers](receivers.md); the engine
is unchanged, because a receiver sensor reaches it as an ordinary poll result: a count on a channel with limits, and optionally
a state of its own. Receiver tests that need no database are in `crates/probeward-sensors/tests/`
(`sensors_receivers.rs` against a scripted receiver, `receivers_net.rs` on real loopback sockets) and in the receiver modules;
the database tests are `crates/probeward-store/tests/db/events.rs` and `crates/probeward-server/tests/runtime/receivers.rs`.

| Behaviour | Sensors | Runtime and store | Browser |
| :--- | :--- | :--- | :--- |
| A matching trap or message turns the sensor to the state it is set to (Warning by the default limit, Warning or Down by `state_on_match`) for as long as it is in the window, and the sensor recovers by itself when it ages out | `sensors_receivers.rs` `a_message_ages_out_of_the_window_and_the_sensor_recovers`; `state_on_match_sets_warning_or_down_only_while_something_matched` | `runtime/receivers.rs` `a_match_that_sets_the_state_pages_once_and_the_sensor_recovers_when_nothing_matches`: two failing polls with the failure count of two open one incident and send one page, the first quiet poll closes it with one recovery, and nothing repeats | not covered |
| A sensor that only counts is visible and pages nobody, however many match | `without_a_filter_every_trap_counts` | `runtime/receivers.rs` `a_sensor_that_only_counts_never_pages_however_many_match` | not covered |
| A match is kept once for the sensor's page however many polls its window covers, also across a restart of the probe, and is read back newest first; retention takes it with the timeline; a sensor keeps at most 1,000 | `each_match_becomes_one_event_however_often_it_is_in_the_window`; `a_restarted_receiver_starts_its_numbering_again_without_losing_events`; `a_flood_keeps_only_the_newest_events_but_counts_them_all` | `store/tests/db/events.rs` (four tests); `runtime/receivers.rs` (paging by `before`, housekeeping, the API) | `91-sensor-screenshots.spec.ts`: the sensor page lists what the runtime server received on its trap and syslog ports |
| A device that floods the probe is cut at its rate limit and the cut is counted against it; another device keeps its allowance; the store stays within its message, time and byte limits | `receivers_net.rs` `a_flood_is_cut_at_the_rate_limit_and_counted`; `a_second_source_keeps_its_own_allowance_during_a_flood`; `drops_unreadable_datagrams_and_a_short_memory_are_said_plainly` | store unit tests in `proto/receiver/store.rs` with a scripted clock (burst and refill, per-source buckets, newest kept, byte budget, retention, the watch limit) | not covered |
| Messages from an address no sensor watches are dropped before they are read; garbage and v3 messages that do not authenticate are counted as unreadable and never kept; a community is never kept | `receivers_net.rs` `garbage_and_unwatched_senders_are_not_kept`; `a_v3_trap_is_read_with_the_sensors_credential_and_only_then`; `a_credential_of_authpriv_does_not_accept_a_message_that_is_not_encrypted`; `a_v2c_trap_is_stored_without_its_community` | not covered | not covered |
| A port that cannot be opened is a visible, explained collection failure of the sensor, not silence | `a_port_that_cannot_be_opened_fails_the_poll_with_what_to_do`; `receivers_net.rs` `a_port_another_program_holds_is_named_in_the_failure`; `a_privileged_port_names_the_capability_it_needs` | not covered | not covered |

## Derived sensors

The rules are in [business process](sensors/business-process.md) and [combined](sensors/combined.md), and how
the engine does it in the "Derived sensors" section of [architecture](architecture.md). Engine tests are in
`crates/probeward-engine/tests/derived.rs` unless named otherwise; runtime tests in
`crates/probeward-server/tests/runtime/derived.rs`; API tests in `crates/probeward-server/tests/api/derived.rs`.

| Behaviour | Engine | Runtime and API | Browser |
| :--- | :--- | :--- | :--- |
| A business process "down when two of three are down": one source down is a warning and pages nothing for the process; the second, once confirmed, opens one incident after the process's own failure count, with the sources named in the page; the first source recovering closes it with one recovery | `a_process_is_down_when_two_of_three_are_down_and_recovers_when_one_returns` | `a_business_process_pages_once_when_its_rule_holds_and_recovers_with_its_sources` (webhook payload, summary, no secret) | picture in `91-sensor-screenshots.spec.ts` (one source down, process in warning) |
| The process follows a change of source straight away, and a source whose values only move does not make it record a sample each time | `the_process_follows_a_change_of_source_at_once_not_a_whole_interval_later`; `a_source_whose_values_only_move_does_not_make_the_sensor_record_a_sample_each_time` | not covered separately | not covered |
| A combined sensor computes sum, average, minimum, maximum and difference of chosen channels; limits on the computed channels page; its state is the worst of its sources or only its limits | `a_combined_sensor_computes_its_channels_from_the_channels_it_names`; `the_sensors_own_limits_apply_to_what_it_computes`; `a_combined_sensor_takes_its_state_from_its_sources_unless_told_not_to`; unit tests in `src/derived.rs` | `a_combined_sensor_sums_its_sources_and_a_deleted_source_leaves_its_value_unknown` (sum and maximum on the status) | picture in `91-sensor-screenshots.spec.ts` |
| A source that is stale, paused or deleted: the channel has no value (or is computed from the rest when told to skip), a rule counts it as `unknown_as` says, the message names it, and the sensor itself neither fails nor pages for it | `a_source_that_goes_stale_leaves_its_value_unknown_and_the_sensor_keeps_working`; `a_paused_source_counts_as_the_process_is_told_and_a_process_with_nothing_to_read_decides_nothing`; `a_deleted_source_is_read_as_unknown_by_name_and_the_rest_still_decide`; `a_source_still_settling_is_left_out_whatever_the_setting` | the deleted source in `a_combined_sensor_sums_its_sources_and_a_deleted_source_leaves_its_value_unknown` | not covered |
| When no source can be read the sensor is Unknown with a reason and an open incident is neither recovered nor repeated by it; the same after a restart, when every source is stale at once | `a_paused_source_counts_as_the_process_is_told_and_a_process_with_nothing_to_read_decides_nothing`; `a_restart_keeps_the_incident_and_does_not_page_again` | not covered | not covered |
| Derived sensors reading each other: a chain follows its sources, a circle (a sensor reading itself included) is refused at save time with its path, and a derived sensor cannot be a master check or a dependency | `a_process_can_read_another_derived_sensor_and_both_follow_the_sources`; `a_process_in_a_circle_of_derived_sensors_is_refused`; `a_derived_sensor_cannot_be_a_master_check_or_a_dependency` | `api/derived.rs` `sources_must_exist_and_derived_sensors_cannot_read_each_other_in_a_circle` | not covered |
| A branch operator cannot read a sensor outside their branch through a derived sensor of their own, and is answered as for one that does not exist | not applicable | `api/derived.rs` `a_branch_operator_cannot_read_a_sensor_outside_the_branch_through_one_of_their_own` | not covered |
| A paused derived sensor is not evaluated and evaluates again when resumed; Scan now evaluates at once without a poll; a derived sensor is never polled | `a_paused_process_is_not_evaluated_and_evaluates_again_when_it_resumes`; `scan_now_evaluates_a_derived_sensor_at_once_without_a_poll` | `polls_of` is zero in the business process runtime test | not covered |

## Flow collectors

The `netflow` and `sflow` sensors sum what a device exports as flows. The design and every limit are in
[architecture](architecture.md#flow-collectors); the engine is unchanged, because a flow sensor reaches it as an ordinary
poll result: rates and shares on channels with limits. No alerting rule is new, so the scenarios below are about what the
channels say and what is bounded, not about incidents (those are the receivers' scenarios above, which a flow sensor shares:
a limit on a channel, the failure count, one page). Tests that need no database are in `crates/probeward-sensors/`: the
decoders and the store in `src/proto/flow/` (hand-made packets, a scripted clock), `tests/sensors_flows.rs` against a
scripted collector, and `tests/flows_net.rs` on real loopback sockets.

| Behaviour | Decoders and store | Sensors | Browser |
| :--- | :--- | :--- | :--- |
| NetFlow v5, v9 and IPFIX are read from hand-made packets: templates (also many unused fields, variable-length and enterprise fields, IPv6), template expiry, replacement and withdrawal, options templates giving the sampling interval, per-domain caches; sFlow v5 flow samples (headers, VLAN, IPv4, IPv6, expanded) and counter samples | `netflow.rs` `v5_flows_are_read_and_scaled_by_the_header`; `v9_needs_the_template_and_reads_data_once_it_has_it`; `templates_are_per_domain_and_expire`; `a_resent_template_replaces_the_old_one`; `ipfix_reads_variable_length_and_enterprise_fields`; `ipfix_ipv6_and_withdrawal`; `options_data_sets_the_sampling_interval`; `a_template_with_many_unused_fields_is_stepped_over_by_length`; `sflow.rs` `a_flow_sample_from_a_packet_header_is_read_with_its_rate`; `vlan_tags_and_udp_are_read`; `sampled_ipv6_is_read`; `counter_samples_give_the_interface_octets`; `expanded_samples_and_unknown_samples` | not covered | not covered |
| Truncated, malformed and hostile datagrams never panic, allocate from a number in the datagram or loop without advancing; template, field, domain and record limits hold | `netflow.rs` `every_truncation_of_a_valid_datagram_is_handled`; `mutated_and_random_datagrams_never_panic` (60,000 datagrams); `hostile_lengths_do_not_allocate_or_loop`; `template_limits_hold`; `records_per_datagram_are_capped`; `sflow.rs` the same three (80,000 datagrams); `store.rs` `hostile_traffic_through_the_store_never_panics` | not covered | not covered |
| Counts are scaled by the sampling rate; a sensor's rate replaces the device's; totals stay exact whatever the tables hold; a scan of 20,000 sources keeps the tables at their limit and the heavy talker on top | `store.rs` `sampling_scales_and_a_sensors_rate_overrides`; `tables_are_bounded_and_totals_stay_exact`; `the_cost_of_a_flow_is_small` | `sensors_flows.rs` `the_channels_are_sums_over_the_covered_window` | the two pictures' tables |
| Only finished intervals count, and only the part of the window the probe has watched; nothing is measured before the first complete interval; a silent device is zero traffic and a growing `since_last_flow_s`, not a failure | `store.rs` `an_interval_is_aggregated_and_kept_when_it_ends`; `what_was_not_watched_for_a_whole_interval_is_not_covered` | `sensors_flows.rs` `before_the_first_complete_interval_nothing_is_measured`; `a_silent_device_is_zero_traffic_and_the_age_of_its_last_flow` | not covered |
| A sensor for an interface sees that interface's traffic in the direction asked; an exporter has at most 16 such scopes; at most the configured number of exporters is watched | `store.rs` `a_scope_sees_only_its_interface`; `scopes_are_bounded`; `exporters_are_bounded` | `sensors_flows.rs` `the_sensor_asks_for_its_device_its_interface_and_its_window`; `parameters_are_checked` | not covered |
| Exporters nobody watches are dropped before decoding; one that floods is cut at its datagram rate and the cut is counted; unreadable datagrams, data without a template and gaps in the sequence are counted and said | `store.rs` `unwatched_exporters_are_dropped_before_decoding`; `a_flood_of_datagrams_is_rate_limited_and_counted`; `unreadable_datagrams_are_counted`; `missing_datagrams_are_found_in_the_sequence`; `templates_work_through_the_store_and_data_without_one_is_counted` | `sensors_flows.rs` `trouble_is_counted_and_said`; `an_approximate_interval_and_a_short_retention_are_reported_as_minimums` | not covered |
| The ring of finished intervals stays within its retention and its byte budget; exporters nobody watches are forgotten | `store.rs` `retention_and_the_byte_budget_bound_the_ring`; `prune_forgets_exporters_nobody_watches` | not covered | not covered |
| Each interval is in one summary event, also when polls overlap, and a restarted collector's events are new; a failure to open the port is a failed poll that says what to do, with the cursor kept | not covered | `sensors_flows.rs` `each_interval_is_in_one_summary_event`; `a_failure_to_listen_is_a_failed_poll_with_the_collectors_words` | `91-sensor-screenshots.spec.ts`: the page lists "Who talked" from IPFIX and sFlow sent to the runtime server's collectors |
| Real datagrams on loopback are collected: v5 and IPFIX on one port, a template that arrives after data, sFlow samples scaled and counters followed, a flood, a port another program holds | `flows_net.rs` (six tests) | not covered | not covered |
| A real router's exports are read: IPFIX from a RouterOS router, sFlow from a VyOS router | `live_flows.rs`, skipped without `PROBEWARD_TEST_FLOW_*` | the same | not covered |

Not covered: the flow sensors have no scenario test through the runtime and PostgreSQL of their own. Their poll result is the
same `PollOutcome::Ok` with events that the receivers' runtime tests already carry through the journal into `sensor_events`,
and the summary event is an ordinary event.

## Inherited permissions verified through UI and API

The M3 exit criterion. The rules are in [access control](access-control.md), how routes declare
them in [declaring access on a route](dev/route-access.md). API tests are in
`crates/probeward-server/tests/api/` against real PostgreSQL; the browser test is
`ui/e2e/19-scoped-access.spec.ts`.

| Behaviour | API | Browser |
| :--- | :--- | :--- |
| Every route answers each principal by its declared need: 404 outside the scope, 403 without the action, allowed otherwise; seven principals (root admin, branch admin, branch operator, branch viewer, a user with no grants, a subtree token, an action-limited token), inside and outside the branch | `access_matrix.rs` `every_route_answers_each_principal_by_its_declared_need`; `every_route_declares_what_it_needs_and_nothing_new_is_open` | "an address outside the branch is not found, in the UI and at the API": a sensor outside the grant shows Sensor not found, and the API answers 404 to reading and to scanning it |
| A grant reaches everything below its node; the highest role on the way counts; moving a node carries access with it and takes it away from the old branch | `access.rs` `grants_are_inherited_and_moves_carry_access_with_them` | "an administrator gives a user operator on one group and the Access panel says why": the grant shows as given on the group and as inherited on the device below it, with its source and what it allows |
| The live event stream follows every change of access: after a grant is removed, a device moves out of the branch, the user is disabled, the session ends or a token is revoked, nothing about the lost nodes arrives and the rest still does, including for an event published between the change's commit and its announcement | `access.rs` `an_open_event_stream_follows_moves_and_grant_changes`; `stream_access.rs` (six tests); `ui/src/stores/tree.test.ts` "drops the nodes the caller lost as soon as their access changes" | not covered |
| A branch user learns nothing about the rest of the tree: the tree, roll-ups, alarms, the timeline, searches, series, credentials, destinations, schedules usage | `access.rs` `a_branch_user_learns_nothing_about_the_rest_of_the_tree`; every answer in the matrix is searched for names and addresses from outside the branch; `leaks.rs` `secrets_appear_nowhere_outside_the_vault` | "the restricted operator sees and changes the branch, and nothing else": the tree shows the branch only, the device menu offers the operator's actions, the Access panel and the Users page are not offered |
| Credentials stay on their targets: changes that would send one elsewhere are refused, and at run time a credential refused for the address fails the sensor loudly, naming it, on the local probe and on a remote one; the ranges are exported | `access.rs` `credentials_stay_on_their_targets`; `runtime/collection.rs` `a_credential_refused_for_the_address_is_a_configuration_failure_that_names_it`; `runtime/probes.rs` `a_credential_refused_for_the_address_fails_the_same_way_on_a_remote_probe`; `config_import.rs` `a_missing_credential_blocks_the_apply_and_is_listed`; `configfiles::export` `every_attribute_of_a_credential_is_exported_or_listed_as_not_configuration` | not covered |
| Scoped tokens never exceed their owner's current rights | `access.rs` `scoped_tokens_stay_within_their_owners_current_rights` | not covered |
| The last administrator cannot be locked out | `access.rs` `the_last_administrator_cannot_be_locked_out` | not covered |
| Grants from provider groups follow the user's membership at every login | `sso.rs` `provisioned_at_first_login_with_grants_from_groups_each_time`; `sso_keycloak.rs` against Keycloak in a container (skipped, with a message, where Docker is missing) | not covered |
| A single sign-on callback from another client is refused and does not cancel the user's sign-in, which their browser completes once | `sso.rs` `a_callback_from_another_browser_cannot_cancel_the_sign_in` | not covered |

## Topology proposals

Probeward proposes which device sits behind which and the operator accepts; see [topology](topology.md). The
reading and the rules are in `probeward-sensors` (`src/topology/`), the scan and accepting in the API, the stored scans in
the store. No alerting behaviour changes: accepting writes an ordinary dependency, whose effect on alerts is covered above.

| Behaviour | Sensors | API and store | Browser |
| :--- | :--- | :--- | :--- |
| The parent of a device is the closest switch on the path from the root, through a chain core, distribution, access and server | `a_chain_of_switches_gives_the_closest_switch_as_parent` | `a_scan_proposes_parents_and_accepting_writes_dependencies` | `19-topology.spec.ts` |
| A neighbour protocol beats the MAC table; LLDP alone, CDP alone and a mix each place devices, with the protocol, the ports and a confidence | `lldp_alone_places_devices_with_high_confidence`; `cdp_names_a_neighbour_by_address_or_name`; `the_neighbour_protocol_wins_over_the_forwarding_table`; `mixed_evidence_each_device_keeps_its_own` | `a_scan_proposes_parents_and_accepting_writes_dependencies` (MAC table and LLDP over scripted agents) | the evidence and confidence in the table |
| A device seen only on an uplink, only by a switch that cannot see the root, by no one, or whose MAC two devices claim gets no proposal and a reason | `a_device_seen_only_on_an_uplink_gets_no_parent_and_a_reason`; `a_device_seen_by_a_switch_that_cannot_see_the_root_is_not_placed_there`; `a_device_seen_nowhere_has_no_proposal_and_says_why`; `two_devices_claiming_one_mac_are_not_placed_by_it` | the reason for the device seen by nobody | the "No parent proposed" list |
| A switch that cannot be read between two readable ones leaves its devices on the nearest readable switch, low confidence, with a note | `an_unreadable_switch_in_the_middle_leaves_its_devices_on_the_nearest_readable_one` | not covered separately | the note under the evidence |
| Neighbour data that forms a loop never loops, and gives the same answer twice | `a_loop_in_the_neighbour_data_terminates_and_is_broken` | not covered | not covered |
| The root is the one the operator chose, or the device that sees the most others, and the result says which | `the_root_is_chosen_by_who_sees_most_when_nobody_says`; `a_root_outside_the_scope_falls_back_and_says_so` | `a_scan_without_a_chosen_root_says_which_it_took` | the line above the table |
| Missing tables are "not offered", a table over the cap is cut and said so, hostile rows are skipped | `a_bare_agent_has_no_tables_and_that_is_not_an_error`; `a_table_over_the_cap_is_cut_and_said_so`; `malformed_rows_are_skipped`; `odd_lldp_chassis_ids_are_dropped_not_trusted`; `a_failing_table_is_reported_and_the_rest_is_kept` | not covered | the note about a cut table |
| Devices without a credential, or outside the credential's ranges, are listed as not read | `plan` unit tests in `src/topology.rs` | `a_scan_proposes_parents_and_accepting_writes_dependencies` | `a scan of devices with no SNMP credential lists each as not read` |
| Accepting adds the parent's master check as a dependency, once; a hand-set one stays; accepting twice changes nothing | not applicable | `a_scan_proposes_parents_and_accepting_writes_dependencies` | `accepting one proposal, then the rest` |
| Accepting is refused, with the reason, when it would make a cycle, when the parent has no master check, or when the caller may not change the device; the other rows still go through | not applicable | `a_proposal_that_would_make_a_cycle_is_refused`; `a_parent_without_a_master_check_is_refused_with_the_reason`; `an_operator_who_may_not_change_the_device_cannot_accept_for_it`; `api/access_matrix.rs` | the refusal and its reason in the result |
| Starting a scan and each accepted proposal are audited; no credential value is in a scan, a response or the audit log | not applicable | `api/audit_coverage.rs`; `a_scan_proposes_parents_and_accepting_writes_dependencies` (searches for the community) | `accepting one proposal, then the rest` (audit) |
| A scan of a remote probe is refused; a bad root is refused | not applicable | `bad_requests_are_refused_plainly` | not covered |
| The latest five scans of a scope are kept and survive a restart; a running one is never removed; deleting the group removes its scans | not applicable | `probeward-store/tests/db/topology.rs` (three tests) | the page shows the stored scan after a reload |

## Anomaly detection

A channel outside its learnt usual range for enough recent polls is shown as an anomaly and never pages; the design is in
[anomaly detection](anomaly-detection.md). The engine tests are in `crates/probeward-engine/tests/anomaly.rs`; the
learning, the stored bands and the API are covered by other layers.

| Behaviour | Engine | Runtime and API | Browser |
| :--- | :--- | :--- | :--- |
| A spike shorter than `persist_n` of `persist_m` polls is not an anomaly | `anomaly.rs` `a_short_spike_is_not_an_anomaly` | not covered | not covered |
| A sustained spike starts one anomaly carrying the value and the band, and it ends with the reason "back in range" when fewer polls breach; the sensor can be asked for its active anomalies | `anomaly.rs` `a_sustained_spike_starts_with_its_value_and_ends_when_back_in_range`; `an_active_anomaly_is_visible_to_the_reader` | `crates/probeward-server/tests/runtime/anomalies.rs` `an_anomaly_is_shown_but_never_pages_even_a_destination_that_wants_warnings` | not covered |
| A busy port going quiet is a "below" anomaly under direction both or below, and nothing under above | `anomaly.rs` `a_busy_port_going_quiet_is_a_below_anomaly_under_both`; `a_busy_port_going_quiet_is_a_below_anomaly_under_below`; `a_busy_port_going_quiet_is_nothing_under_above` | not covered | not covered |
| An anomaly never changes health, opens an incident, counts as a failure, changes the sensor's state or notifies, not even a destination that opts in to warnings | `anomaly.rs` `an_anomaly_never_pages_even_to_a_destination_that_wants_warnings` | `crates/probeward-server/tests/runtime/anomalies.rs` `an_anomaly_is_shown_but_never_pages_even_a_destination_that_wants_warnings` | not covered |
| A learning or missing band is never evaluated; a band withdrawn while an anomaly is active ends it as "learning again" and clears the window | `anomaly.rs` `a_learning_band_is_never_evaluated`; `a_channel_without_a_band_is_never_evaluated`; `a_withdrawn_band_ends_the_anomaly_as_learning_again`; `a_band_missing_from_the_next_slot_ends_the_anomaly_as_learning_again` | not covered | not covered |
| A failed poll, a sample without the channel and a replayed sample leave the window as it is | `anomaly.rs` `a_failed_poll_leaves_the_window_as_it_is`; `a_sample_without_the_channel_leaves_the_window_as_it_is`; `replayed_samples_are_never_evaluated` | not covered | not covered |
| Pause, a maintenance window, turning the settings off and removing the sensor end an active anomaly with the reasons "paused", "maintenance", "settings changed" and "removed", and nothing is evaluated while paused or in maintenance | `anomaly.rs` `pausing_ends_an_active_anomaly_and_clears_the_window`; `a_maintenance_window_ends_an_active_anomaly_and_blocks_evaluation`; `turning_the_settings_off_ends_the_anomaly_as_settings_changed`; `removing_the_sensor_ends_its_anomaly_as_removed` | not covered | not covered |
| A restart keeps an active anomaly without announcing it again, and a snapshot from before anomaly detection loads with none | `anomaly.rs` `a_snapshot_keeps_an_active_anomaly_and_does_not_announce_it_again`; `a_snapshot_from_before_anomaly_detection_still_loads` | not covered | not covered |
| Anomaly settings are validated naming the channel (422), the kind's defaults are overlaid by a sensor's own entry as a whole, and only channels that are not off reach the engine | not covered | `crates/probeward-server/tests/api/anomalies.rs` `settings_are_validated_naming_the_channel_and_effective_settings_overlay_the_defaults`; `engine_config.rs` `anomaly_settings_are_defaults_overlaid_with_overrides_and_off_is_left_out`; `catalog.rs` `interface_traffic_is_watched_by_default_and_nothing_else_is` | not covered |
| Re-baselining needs the right to edit the sensor, is audited and shows on the timeline | not covered | `crates/probeward-server/tests/api/anomalies.rs` `rebaseline_needs_the_right_to_edit_and_is_audited` | not covered |
| The band over a time range is read from the stored profile in 5-minute steps, at most 31 days, 404 when the channel is not watched, and only for readers of the sensor | not covered | `crates/probeward-server/tests/api/anomalies.rs` `the_band_is_expanded_over_the_range_in_five_minute_steps`; `the_band_is_for_readers_of_the_sensor_only` | not covered |
| The anomalies list is grouped by device, the busiest device first, and holds only what the caller may see | not covered | `crates/probeward-server/tests/api/anomalies.rs` `active_anomalies_are_grouped_by_device_and_filtered_by_what_the_caller_may_see` | not covered |
| Anomaly settings survive an export and import, and invalid ones in a file are refused naming the channel | not covered | `crates/probeward-server/tests/api/config_files.rs` `channel_anomaly_is_exported_and_survives_an_import`; `config_import.rs` `invalid_anomaly_settings_in_a_file_are_refused_naming_the_channel`; `config_schema.rs` `the_schema_describes_channel_anomaly_as_the_importer_reads_it` | not covered |
| A watched channel is learnt from its rollups and the engine is handed the band of the current 5-minute slot, at start-up and at every slot boundary; too little history is sent as learning; a changed setting is learnt again within a minute; a re-baseline sends the channel back to learning; rows of channels no longer watched are deleted and the engine told; ended one-off maintenance windows are kept out of the learning input | not covered (store: `crates/probeward-store/tests/db/baselines.rs`, `src/baselines/compute.rs`) | `runtime/baselines.rs` `the_engine_gets_the_band_of_the_current_slot`; `a_channel_with_too_little_history_is_sent_as_learning`; `a_changed_setting_is_learnt_again_within_a_minute`; `a_rebaseline_sends_the_channel_back_to_learning`; `rows_of_channels_no_longer_watched_are_deleted_and_the_engine_told`; `a_maintenance_window_keeps_its_hours_out_of_the_band` | not covered |

## Warden

A Warden is a process on a probe's host that investigates an incident, and in some modes repairs it, with the
credentials the core seals for it. The core side is tested here; the Warden process is not part of these tests.
`warden.rs` below is `crates/probeward-server/tests/api/warden.rs`; the store tests are in
`crates/probeward-store/tests/db/wardens.rs`; the pure decisions are unit tests in
`crates/probeward-server/src/wardens/mod.rs`. Every time is a simulated `now`.

| Behaviour | Engine and store | API | Browser |
| :--- | :--- | :--- | :--- |
| The `warden` setting is inherited whole, the nearest wins, and `off` below turns it off | `crates/probeward-engine/src/inherit.rs` `the_nearest_warden_policy_wins_as_a_whole_and_none_means_off` | `warden.rs` `the_policy_is_inherited_admin_only_and_falls_back_to_report` | not covered |
| Only an administrator sets `warden` (403 `warden_admin_only`), and an unknown playbook is refused | not covered | `warden.rs` `the_policy_is_inherited_admin_only_and_falls_back_to_report` | not covered |
| A policy with no playbook, or whose playbook is gone, works in report mode | `wardens/mod.rs` unit tests | `warden.rs` `the_policy_is_inherited_admin_only_and_falls_back_to_report` | not covered |
| An incident under a policy queues one session; the Warden claims it, gets the incident, the playbook and the hosts, and nothing else waits | `wardens.rs` (store) | `warden.rs` `report_mode_investigates_reports_and_seals_exactly_the_hosts_credentials` | not covered |
| The credentials are sealed to the Warden's key for the session and open to exactly the hosts' credentials marked for release, checked again at release time | `wardens.rs` (store) | `warden.rs` `report_mode_investigates_reports_and_seals_exactly_the_hosts_credentials`; `credentials_are_released_only_when_allowed` | not covered |
| Credentials are refused before the claim, a second time in one step, past the deadline, after the finish, after a cancel, and to another Warden's token (404) | `wardens.rs` (store) | `warden.rs` `credentials_are_released_only_when_allowed`; `no_release_after_the_deadline_or_a_cancel`; `report_mode_investigates_reports_and_seals_exactly_the_hosts_credentials` | not covered |
| No credential value, nor a line of a private key, reaches an answer, the session tables, the audit trail or the timeline, even when the Warden sends it back in events, a report, a proposal or a failure reason | `crates/probeward-server/src/wardens/scrub.rs` unit tests | `warden.rs` `canaries_sent_back_in_events_reports_and_failures_are_never_stored`, and the canary check at the end of the other tests | not covered |
| Report mode refuses a fix and a proposal and records the refusal; fix mode may fix while investigating | `wardens/mod.rs` unit tests | `warden.rs` `fix_mode_may_fix_while_investigating_and_other_modes_may_not` | not covered |
| Propose mode waits for an administrator (an operator gets 403), an approval is given once, and the approved action is claimed as an execute step with its own release | not covered | `warden.rs` `propose_mode_waits_for_approval_then_executes_the_action` | not covered |
| A proposal for an action the playbook does not hold is refused and the session reports | not covered | `warden.rs` `a_proposal_for_an_action_not_in_the_playbook_is_refused` | not covered |
| A busy device, three sessions for a device in an hour, and ten sessions waiting for a Warden each skip the session and say why on the timeline | `wardens/mod.rs` unit tests | `warden.rs` `a_busy_device_the_hourly_limit_and_a_full_queue_each_skip_and_say_why` | not covered |
| Unclaimed after 10 minutes, undecided after 24 hours, investigating past 15 minutes, an approved action unclaimed after 10 minutes and executing past 5 minutes each end the session | `wardens.rs` (store) | `warden.rs` `every_deadline_expires_with_a_simulated_now` | not covered |
| An incident still open after the policy's start delay gets exactly one session, queued then, with its claim deadline counted from then | `wardens/mod.rs` unit tests (`a_session_starts_once_the_incident_has_been_open_for_the_delay`) | `warden.rs` `an_incident_still_open_after_the_start_delay_gets_exactly_one_session` | not covered |
| An incident that closes within the start delay gets no session, sends nothing, and the timeline says it closed before the Warden delay | `wardens/mod.rs` unit tests | `warden.rs` `an_incident_that_recovers_within_the_start_delay_gets_no_session` | not covered |
| A start delay of 0 queues at once; a policy without one waits 5 minutes; a delay outside 0 to 86400 seconds is refused | `wardens/mod.rs` unit tests (`a_policy_without_a_delay_waits_five_minutes`) | `warden.rs` `a_start_delay_of_zero_queues_at_once_and_the_bounds_are_checked` | `ui/src/components/forms/WardenPolicyRow.test.ts` |
| The busy device and the limits are checked when the start delay is over, not when the incident opens | `wardens/mod.rs` unit tests (`the_setup_ignores_the_limits_that_decide_applies`) | `warden.rs` `the_busy_device_and_the_limits_are_checked_when_the_delay_is_over` | not covered |
| An incident that closes cancels a session not yet started and expires a proposal | not covered | `warden.rs` `closing_the_incident_cancels_what_has_not_started_and_expires_a_proposal` | not covered |
| Switching every Warden off, or disabling one, ends its open sessions, tells a working Warden to stop and queues nothing new | not covered | `warden.rs` `the_switch_and_a_disabled_warden_stop_everything` | not covered |
| A Warden's token works only on the Warden's API; a browser session and a `pwt_` token are refused there; a rotated token stops at once, and the token is in no list or audit record | not covered | `warden.rs` `a_warden_token_is_accepted_only_on_the_warden_api_and_nothing_else_there`; `access_matrix.rs` | not covered |
| The setting survives an export and import, naming the playbook by name and keeping its start delay | not covered | `warden.rs` `export_and_import_carry_the_policy_by_playbook_name` | not covered |
| A finished, failed or expired session, and a proposal, are sent to the destinations the incident's opening was sent to, with a payload that matches the schema and holds no credential value; an incident that paged nobody and a cancelled session send nothing | `notify/render.rs` unit tests (every form, escaping, the chat limits) | `warden.rs` `a_sessions_report_or_failure_is_sent_to_whoever_the_incident_paged`; `a_proposal_is_sent_with_the_action_it_waits_on` | not covered |
| Every administrative change is audited | not covered | `audit_coverage.rs` `every_changing_route_writes_an_audit_record` | not covered |

Not covered: the Warden process itself, the browser, and the `maintenance_session_changed` event on the live
stream. The event is sent, and filtered by sensor like the other events, but no test reads it.

## Pilot exercises

| Exercise | Covered by | What a test cannot tell |
| :--- | :--- | :--- |
| 1. Time from download, prerequisites apart | The install path is checked by building `deploy/Dockerfile` and bringing up `deploy/compose.yml` (setup, a ping sensor polling as a non-root user, a webhook test reaching a receiver). `10-onboarding.spec.ts` "setup creates the administrator and hands over to discovery". | How long a person takes, and where they get stuck. |
| 2. Discovery timer: first device with a useful sensor | `10-onboarding.spec.ts` "discovering 127.0.0.1 finds the local listeners and applying it starts monitoring"; `runtime/discovery.rs` `discovery_applies_idempotently_and_rediscovery_never_deletes`, `a_selection_applies_only_the_chosen_addresses_and_unknown_ones_are_refused`, `without_a_target_group_the_destination_becomes_the_probes_rule` | Discovery against the pilots' own SNMP and SSH devices. The browser test finds TCP listeners and ping on 127.0.0.1 only. |
| 3. Alert timer: a clearly labelled test incident arrives | `10-onboarding.spec.ts` "a signed webhook and an email destination, each tested end to end" (Send test reaches the webhook receiver and Mailpit); `12-controls.spec.ts` (a simulated incident pages as SIMULATED) | Whether the label is clear to the person reading it on their phone. |
| 4. Cause and clear a controlled outage on the real polling path | `11-first-alert.spec.ts` stops and restarts a real web server | An outage on the pilots' own services and networks. |
| 5. Recreate one existing group from their current tool | Not covered. Adding groups, devices, sensors, inherited settings, dependencies and rules by hand is exercised piecemeal (`04-inheritance.spec.ts`, `10-onboarding.spec.ts`, `collection.rs` `live_configuration_changes_take_effect`). | The count of manual edits and the time spent: that is the measurement. |
| 6. Interview: what prompted the look, what keeps them, WinRM | Not testable. | Everything. |

## Not covered

Stated plainly so nobody assumes otherwise:

- **Suppression and dependencies in the browser.** The master-check and switch scenarios are checked in the
  engine and runtime suites, but no browser test shows a suppressed sensor with its reason.
- **A down webhook receiver in the browser.** Retries, one event id and exhausted deliveries are checked in the
  runtime suite; the "Notifications that need attention" list on the Alarms page is not driven by a browser test
  against a failing receiver.
- **Two unrelated devices in one group** is checked in the engine only, not against the running server.
- **Discord, Telegram, Slack and Microsoft Teams** are checked against local stand-ins for their APIs
  (`channels.rs`, `grouping.rs`, `teams.rs`), never against the real services. For Teams that means nobody has
  checked in these tests how a channel shows the card; the card follows the Adaptive Card schema 1.4 that Teams
  documents.
- **SNMP and SSH sensors against real devices.** The sensor suites use local daemons (`sensors_snmp.rs`,
  `sensors_ssh.rs`), which are skipped where `PROBEWARD_SKIP_DAEMON_TESTS` is set. The browser suite has no SNMP
  or SSH target, so discovery with credentials is not exercised in the browser.
- **Repeat notifications** while an incident is unacknowledged are checked in the engine (`alerting.rs`), not in
  the browser, which sets the repeat interval to 0 to keep the counts exact.
- **Notification schedules in the browser.** Delayed pages are checked in the engine and runtime suites; the
  browser suite attaches a monitoring schedule only.
- **Schedules and windows on probe incidents in the browser.** Checked in the engine and runtime suites; the
  browser suite has no remote probe.
- **TLS through Caddy** is checked only by the manual Compose run, not by an automated test.
- **Receivers against real devices in the browser.** The pictures of the trap and syslog sensors are made with messages sent
  from the loopback address; the real routers were checked with the live test only (`live_receivers.rs`), outside the
  browser suite. A remote probe's receiver is the same code as the local one, but no test runs one against a remote probe.
- **Flow collectors against many real devices.** The two lab routers export a few hundred packets a second at most; the
  limits, the table bounds and the cost per flow are tested with synthetic traffic, and no test sends a million flows a
  second. A remote probe's collector is the same code as the local one; no test runs one against a remote probe.
- **Topology against real switches.** The reading is tested against scripted SNMP agents built from the MIBs, and the
  browser suite shows a stored scan because the rig has no agent that answers LLDP and forwarding tables. No test reads a
  real switch, and no test scans a remote probe (they are refused).
- **Timing and usability** in the pilot exercises, and exercises 5 and 6, need people.
