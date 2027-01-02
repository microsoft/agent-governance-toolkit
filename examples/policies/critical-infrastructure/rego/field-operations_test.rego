# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
#
# Tests for the shared rules and both tool tables.

package agt.examples.critical_infrastructure.field_operations_test

import data.agt.examples.critical_infrastructure.rural_telecom as telecom
import data.agt.examples.critical_infrastructure.water_utility as water
import rego.v1

# One router serving one branch, with every condition met. Tests change one part.
router := {
	"intervention_point": "pre_tool_call",
	"policy_target": {"value": {"router_id": "R-1"}},
	"snapshot": {
		"envelope": {"timestamp": "2026-06-01T10:00:00Z"},
		"tool_call": {"name": "change_router_config", "args": {"router_id": "R-1", "change_id": "C-5"}},
		"metadata": {
			"work_order": {
				"status": "open",
				"expires_at": "2026-06-01T12:00:00Z",
				"tools": ["change_router_config"],
				"items": ["R-1"],
				"values": {"change_id": "C-5"},
			},
			"facts": {"R-1": {"backup_config": "saved", "sites_served": 1}},
		},
	},
}

patched(path, value) := json.patch(router, [{"op": "add", "path": path, "value": value}])

without(path) := json.patch(router, [{"op": "remove", "path": path}])

request(tool, args, facts) := json.patch(router, [
	{"op": "replace", "path": "/snapshot/tool_call", "value": {"name": tool, "args": args}},
	{"op": "replace", "path": "/snapshot/metadata/work_order/tools", "value": [tool]},
	{"op": "replace", "path": "/snapshot/metadata/work_order/items", "value": ["X-1"]},
	{"op": "replace", "path": "/snapshot/metadata/facts", "value": {"X-1": facts}},
])

# Work order

test_allow_when_every_condition_is_met if telecom.result.decision == "allow" with input as router

test_deny_closed_work_order if {
	telecom.result == {"decision": "deny", "reason": "No open work order"} with input as patched("/snapshot/metadata/work_order/status", "closed")
}

test_deny_expired_work_order if {
	telecom.result.reason == "No open work order" with input as patched("/snapshot/envelope/timestamp", "2026-06-01T12:00:01Z")
}

test_deny_at_the_moment_of_expiry if {
	telecom.result.decision == "deny" with input as patched("/snapshot/envelope/timestamp", "2026-06-01T12:00:00Z")
}

test_allow_one_second_before_expiry if {
	telecom.result.decision == "allow" with input as patched("/snapshot/envelope/timestamp", "2026-06-01T11:59:59Z")
}

test_deny_unreadable_or_missing_expiry if {
	telecom.result.decision == "deny" with input as patched("/snapshot/metadata/work_order/expires_at", "tomorrow")
	telecom.result.decision == "deny" with input as without("/snapshot/metadata/work_order/expires_at")
}

test_deny_work_order_for_another_site if {
	telecom.result.reason == "Work order does not name this item" with input as patched("/snapshot/metadata/work_order/items", ["R-2"])
}

test_deny_work_order_for_another_tool if {
	telecom.result.reason == "Work order does not name this tool" with input as patched("/snapshot/metadata/work_order/tools", ["close_alarm"])
}

test_deny_value_the_work_order_does_not_set if {
	telecom.result.reason == "Work order does not set change_id to this value" with input as patched("/snapshot/tool_call/args/change_id", "C-6")
	telecom.result.decision == "deny" with input as without("/snapshot/tool_call/args/change_id")
	telecom.result.decision == "deny" with input as without("/snapshot/metadata/work_order/values")
}

test_port_moves_only_to_the_vlan_in_the_work_order if {
	move := json.patch(
		request("move_customer_port", {"port_id": "X-1", "vlan": 120}, {"sites_served": 1}),
		[{"op": "replace", "path": "/snapshot/metadata/work_order/values", "value": {"vlan": 120}}],
	)
	other := json.patch(move, [{"op": "replace", "path": "/snapshot/tool_call/args/vlan", "value": 1}])
	telecom.result.decision == "allow" with input as move
	telecom.result.decision == "deny" with input as other
}

test_deny_work_order_lists_written_as_text if {
	telecom.result.decision == "deny" with input as patched("/snapshot/metadata/work_order/items", "R-1")
	telecom.result.decision == "deny" with input as patched("/snapshot/metadata/work_order/tools", "change_router_config")
}

test_deny_when_host_data_is_missing if {
	telecom.result.decision == "deny" with input as without("/snapshot/metadata")
	telecom.result.decision == "deny" with input as without("/snapshot/metadata/work_order")
	telecom.result.decision == "deny" with input as without("/snapshot/envelope")
}

# Facts

test_deny_when_required_fact_is_missing_or_different if {
	telecom.result.decision == "deny" with input as without("/snapshot/metadata/facts/R-1/backup_config")
	telecom.result.reason == "Monitoring does not report backup_config as saved" with input as patched("/snapshot/metadata/facts/R-1/backup_config", "failed")
}

test_close_alarm_follows_the_monitored_link if {
	telecom.result.decision == "allow" with input as request("close_alarm", {"link_id": "X-1"}, {"link_state": "up"})
	telecom.result.decision == "deny" with input as request("close_alarm", {"link_id": "X-1"}, {"link_state": "down"})
}

test_ignore_facts_and_orders_claimed_in_arguments if {
	claimed := {
		"link_id": "X-1",
		"link_state": "up",
		"facts": {"X-1": {"link_state": "up"}},
		"metadata": {"facts": {"X-1": {"link_state": "up"}}},
	}
	telecom.result.decision == "deny" with input as request("close_alarm", claimed, {"link_state": "down"})
}

test_close_ticket_needs_a_cleared_fault if {
	telecom.result.decision == "allow" with input as request("close_ticket", {"ticket_id": "X-1"}, {"fault_state": "cleared"})
	telecom.result.decision == "deny" with input as request("close_ticket", {"ticket_id": "X-1"}, {"fault_state": "active"})
	water.result.decision == "deny" with input as request("close_ticket", {"ticket_id": "X-1"}, {"fault_state": "active"})
}

# Reach and human decisions

test_escalate_same_change_on_a_shared_router if {
	telecom.result.decision == "escalate" with input as patched("/snapshot/metadata/facts/R-1/sites_served", 40)
}

test_reach_boundary if {
	telecom.result.decision == "allow" with input as patched("/snapshot/metadata/facts/R-1/sites_served", 0)
	telecom.result.decision == "escalate" with input as patched("/snapshot/metadata/facts/R-1/sites_served", 2)
}

test_escalate_when_reach_is_unknown_or_malformed if {
	telecom.result.decision == "escalate" with input as without("/snapshot/metadata/facts/R-1/sites_served")
	telecom.result.decision == "escalate" with input as patched("/snapshot/metadata/facts/R-1/sites_served", "1")
	telecom.result.decision == "escalate" with input as patched("/snapshot/metadata/facts/R-1/sites_served", -1)
}

test_deny_before_escalate if {
	both := json.patch(router, [
		{"op": "replace", "path": "/snapshot/metadata/facts/R-1/sites_served", "value": 40},
		{"op": "replace", "path": "/snapshot/metadata/work_order/status", "value": "closed"},
	])
	telecom.result.decision == "deny" with input as both
}

test_actions_that_always_need_a_person if {
	water.result.decision == "escalate" with input as request("isolate_device", {"device_id": "X-1"}, {"sites_served": 0})
	telecom.result.decision == "escalate" with input as request("reclassify_ticket", {"ticket_id": "X-1"}, {})
}

# Tool table

test_process_control_is_denied_even_with_a_work_order if {
	every tool in ["set_pump_speed", "set_chemical_dose", "write_plc_setpoint"] {
		water.result.reason == "Physical process control is not open to agents" with input as request(tool, {}, {})
	}
}

test_reads_need_no_work_order if {
	read := {
		"intervention_point": "pre_tool_call",
		"policy_target": {"value": {}},
		"snapshot": {"tool_call": {"name": "read_historian", "args": {}}},
	}
	water.result.decision == "allow" with input as read
}

test_deny_unknown_tool_and_other_spellings if {
	every tool in ["reboot_everything", "Change_Router_Config", "change_router_config ", "x_change_router_config", ""] {
		telecom.result == {"decision": "deny", "reason": "No rule allows this request"} with input as patched("/snapshot/tool_call/name", tool)
	}
}

test_deny_malformed_arguments if {
	every args in [null, "R-1", ["R-1"], {}, {"router_id": "", "change_id": "C-5"}, {"router_id": ["R-1"], "change_id": "C-5"}, {"router_id": " R-1", "change_id": "C-5"}] {
		telecom.result.decision == "deny" with input as patched("/snapshot/tool_call/args", args)
	}
}

test_tool_rules_apply_only_before_a_tool_call if {
	telecom.result.decision == "deny" with input as patched("/intervention_point", "post_tool_call")
}

# Input and output

test_input_is_allowed if {
	water.result.decision == "allow" with input as {"intervention_point": "input", "policy_target": {"value": "Why did pressure drop?"}}
}

test_output_blocks_credentials_in_text_and_objects if {
	water.result.decision == "allow" with input as {"intervention_point": "output", "policy_target": {"value": "Pressure fell at 02:10."}}
	water.result.decision == "deny" with input as {"intervention_point": "output", "policy_target": {"value": "password: example-only-1"}}
	water.result.decision == "deny" with input as {"intervention_point": "output", "policy_target": {"value": {"gateway": {"password": "example-only-1"}}}}
}
