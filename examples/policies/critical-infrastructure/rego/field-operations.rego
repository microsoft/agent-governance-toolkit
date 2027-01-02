# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
#
# Shared rules for agents that help small infrastructure operators.
#
# Each sector file passes in a table of tools. Every tool has a kind:
#   read     looks at data and changes nothing
#   change   needs an open work order that names the tool and the item
#   control  moves physical equipment and is never open to the agent
#
# A "change" entry also carries:
#   item       the argument that names the equipment, alarm or ticket
#   match      other arguments whose value the work order must set
#   requires   facts the monitoring system must report first
#   max_sites  how many sites may depend on the item before a person decides
#   ask        true when a person always decides
#
# Work orders and facts come from snapshot.metadata, which the host fills from
# its own systems. Values with the same names in the tool arguments are written
# by the model and are ignored.

package agt.examples.critical_infrastructure.field_operations

import rego.v1

default decide(_, _) := {"decision": "deny", "reason": "No rule allows this request"}

decide(request, _) := {"decision": "allow", "reason": "Input is not restricted"} if {
	request.intervention_point == "input"
}

decide(request, _) := {"decision": "deny", "reason": "Output contains a credential"} if {
	request.intervention_point == "output"
	_has_credential(request)
}

decide(request, _) := {"decision": "allow", "reason": "Output is clear"} if {
	request.intervention_point == "output"
	not _has_credential(request)
}

decide(request, tools) := {"decision": "allow", "reason": "Read-only tool"} if {
	_tool(request, tools).kind == "read"
}

decide(request, tools) := {"decision": "deny", "reason": "Physical process control is not open to agents"} if {
	_tool(request, tools).kind == "control"
}

decide(request, tools) := {"decision": "deny", "reason": concat("; ", sort(problems))} if {
	_tool(request, tools).kind == "change"
	problems := _problems(request, tools)
	count(problems) > 0
}

decide(request, tools) := {"decision": "escalate", "reason": concat("; ", sort(questions))} if {
	_tool(request, tools).kind == "change"
	count(_problems(request, tools)) == 0
	questions := _questions(request, tools)
	count(questions) > 0
}

decide(request, tools) := {"decision": "allow", "reason": "Work order, facts and reach are in order"} if {
	_tool(request, tools).kind == "change"
	count(_problems(request, tools)) == 0
	count(_questions(request, tools)) == 0
}

# Tool names match exactly, so an unknown name or another spelling has no entry.
_tool(request, tools) := tools[request.snapshot.tool_call.name] if {
	request.intervention_point == "pre_tool_call"
}

_item(request, tools) := item if {
	item := request.snapshot.tool_call.args[_tool(request, tools).item]
	is_string(item)
}

_order(request) := request.snapshot.metadata.work_order

_fact(request, tools, name) := request.snapshot.metadata.facts[_item(request, tools)][name]

# Each problem is a reason to refuse. Missing information counts as a problem.
_problems(request, tools) := problems if {
	work_order := {"No open work order" | not _order_open(request)}
	tool := {"Work order does not name this tool" | not _order_names_tool(request)}
	item := {"Work order does not name this item" | not _order_names_item(request, tools)}
	facts := {msg |
		some name, wanted in _tool(request, tools).requires
		not _fact_is(request, tools, name, wanted)
		msg := sprintf("Monitoring does not report %s as %s", [name, wanted])
	}
	values := {msg |
		some name in _tool(request, tools).match
		not _order_sets(request, name)
		msg := sprintf("Work order does not set %s to this value", [name])
	}
	problems := (((work_order | tool) | item) | values) | facts
}

# Each question is a reason to stop and ask a person.
_questions(request, tools) := questions if {
	always := {"This action always needs a person" | _tool(request, tools).ask == true}
	reach := {"Too many sites depend on this item, or the number is unknown" | not _reach_ok(request, tools)}
	questions := always | reach
}

_order_open(request) if {
	_order(request).status == "open"
	now := time.parse_rfc3339_ns(request.snapshot.envelope.timestamp)
	now < time.parse_rfc3339_ns(_order(request).expires_at)
}

_order_names_tool(request) if {
	request.snapshot.tool_call.name in _order(request).tools
}

_order_names_item(request, tools) if {
	_item(request, tools) in _order(request).items
}

_order_sets(request, name) if {
	_order(request).values[name] == request.snapshot.tool_call.args[name]
}

_fact_is(request, tools, name, wanted) if _fact(request, tools, name) == wanted

# A tool without max_sites has no reach of its own, such as closing a ticket.
_reach_ok(request, tools) if not _tool(request, tools).max_sites

_reach_ok(request, tools) if {
	sites := _fact(request, tools, "sites_served")
	sites >= 0
	sites <= _tool(request, tools).max_sites
}

_has_credential(request) if {
	regex.match(
		`(?i)(api[_-]?key|password|secret|token)["']?\s*[:=]\s*["']?\S{6,}`,
		sprintf("%v", [request.policy_target.value]),
	)
}
