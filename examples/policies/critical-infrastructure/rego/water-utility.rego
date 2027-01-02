# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
#
# Tools for a small water utility. Replace the names with your own.
# The agent may study the historian copy. It never gets a path to the pumps.

package agt.examples.critical_infrastructure.water_utility

import data.agt.examples.critical_infrastructure.field_operations
import rego.v1

tools := {
	"read_historian": {"kind": "read"},
	"read_alarm_history": {"kind": "read"},
	"set_pump_speed": {"kind": "control"},
	"set_chemical_dose": {"kind": "control"},
	"write_plc_setpoint": {"kind": "control"},
	"close_ticket": {"kind": "change", "item": "ticket_id", "match": [], "requires": {"fault_state": "cleared"}},
	"restart_telemetry_gateway": {"kind": "change", "item": "device_id", "match": [], "requires": {}, "max_sites": 1},
	"isolate_device": {"kind": "change", "item": "device_id", "match": [], "requires": {}, "ask": true},
}

result := field_operations.decide(input, tools)
