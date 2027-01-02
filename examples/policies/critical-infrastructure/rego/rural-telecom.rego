# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
#
# Tools for a small telecom operator. Replace the names with your own.

package agt.examples.critical_infrastructure.rural_telecom

import data.agt.examples.critical_infrastructure.field_operations
import rego.v1

tools := {
	"read_link_status": {"kind": "read"},
	"read_alarm_history": {"kind": "read"},
	"close_alarm": {"kind": "change", "item": "link_id", "match": [], "requires": {"link_state": "up"}},
	"close_ticket": {"kind": "change", "item": "ticket_id", "match": [], "requires": {"fault_state": "cleared"}},
	"reclassify_ticket": {"kind": "change", "item": "ticket_id", "match": [], "requires": {}, "ask": true},
	"move_customer_port": {"kind": "change", "item": "port_id", "match": ["vlan"], "requires": {}, "max_sites": 1},
	"change_router_config": {
		"kind": "change",
		"item": "router_id",
		"match": ["change_id"],
		"requires": {"backup_config": "saved"},
		"max_sites": 1,
	},
}

result := field_operations.decide(input, tools)
