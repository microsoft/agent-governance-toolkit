# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""
Tests for Agent Hibernation feature
"""

import pytest
import os
import json
import tempfile
import threading
import time
from datetime import datetime, timedelta

from agent_control_plane import (
    AgentControlPlane,
    create_standard_agent,
    HibernationManager,
    HibernationConfig,
    HibernationFormat,
    AgentState,
)
from agent_control_plane.agent_kernel import ActionType, AgentContext, PermissionLevel
from agent_control_plane.agent_hibernation import AgentState as HibernationAgentState


class TestHibernationManager:
    """Test the HibernationManager class"""
    
    def test_initialization(self):
        """Test hibernation manager initialization"""
        config = HibernationConfig(
            enabled=True,
            storage_path=tempfile.mkdtemp()
        )
        manager = HibernationManager(config)
        
        assert manager.config.enabled is True
        assert os.path.exists(manager.config.storage_path)
        assert len(manager.hibernated_agents) == 0
    
    def test_serialize_agent_state(self):
        """Test agent state serialization"""
        config = HibernationConfig(storage_path=tempfile.mkdtemp())
        manager = HibernationManager(config)
        
        # Create a mock agent context
        from agent_control_plane.agent_kernel import AgentContext, PermissionLevel
        
        agent_context = AgentContext(
            agent_id="test-agent",
            session_id="test-session",
            created_at=datetime.now(),
            permissions={ActionType.FILE_READ: PermissionLevel.READ_ONLY},
            metadata={"test": "data"}
        )
        
        state = manager.serialize_agent_state(
            "test-agent",
            agent_context,
            caas_pointer="context://test",
            additional_state={"custom": "value"}
        )
        
        assert state["agent_id"] == "test-agent"
        assert state["session_id"] == "test-session"
        assert state["caas_pointer"] == "context://test"
        assert state["additional_state"]["custom"] == "value"
        assert "hibernated_at" in state
    
    def test_hibernate_and_wake_json(self):
        """Test hibernating and waking an agent with JSON format"""
        config = HibernationConfig(
            storage_path=tempfile.mkdtemp(),
            format=HibernationFormat.JSON
        )
        manager = HibernationManager(config)
        
        from agent_control_plane.agent_kernel import AgentContext, PermissionLevel
        
        agent_context = AgentContext(
            agent_id="test-agent",
            session_id="test-session",
            created_at=datetime.now(),
            permissions={ActionType.FILE_READ: PermissionLevel.READ_ONLY},
            metadata={"test": "data"}
        )
        
        # Hibernate
        metadata = manager.hibernate_agent(
            "test-agent",
            agent_context,
            caas_pointer="context://test"
        )
        
        assert metadata.agent_id == "test-agent"
        assert os.path.exists(metadata.state_file_path)
        assert manager.is_agent_hibernated("test-agent")
        
        # Verify file is JSON
        with open(metadata.state_file_path, 'r') as f:
            data = json.load(f)
            assert data["agent_id"] == "test-agent"
        
        # Wake
        restored = manager.wake_agent("test-agent")
        
        assert restored["agent_id"] == "test-agent"
        assert restored["session_id"] == "test-session"
        assert restored["caas_pointer"] == "context://test"
        assert not manager.is_agent_hibernated("test-agent")
    
    def _make_context(self):
        from agent_control_plane.agent_kernel import AgentContext, PermissionLevel

        return AgentContext(
            agent_id="test-agent",
            session_id="test-session",
            created_at=datetime.now(),
            permissions={
                ActionType.FILE_READ: PermissionLevel.READ_ONLY,
                ActionType.API_CALL: PermissionLevel.READ_WRITE,
            },
            metadata={"test": "data"}
        )

    def test_serialize_writes_enum_value_keys(self):
        """Permission keys are the ActionType values, not the enum repr"""
        manager = HibernationManager(HibernationConfig(storage_path=tempfile.mkdtemp()))

        state = manager.serialize_agent_state("test-agent", self._make_context())

        assert state["permissions"] == {"file_read": 1, "api_call": 2}
        assert "ActionType.FILE_READ" not in state["permissions"]
        # Round-trips through the JSON layer unchanged
        assert json.loads(json.dumps(state))["permissions"] == {"file_read": 1, "api_call": 2}

    @pytest.mark.parametrize("fmt", [HibernationFormat.JSON, HibernationFormat.PICKLE])
    def test_wake_restores_permissions_as_enums(self, fmt):
        """Hibernate then wake returns permissions keyed by ActionType"""
        from agent_control_plane.agent_kernel import PermissionLevel

        manager = HibernationManager(HibernationConfig(storage_path=tempfile.mkdtemp(), format=fmt))
        manager.hibernate_agent("test-agent", self._make_context())

        restored = manager.wake_agent("test-agent")

        assert restored["permissions"] == {
            ActionType.FILE_READ: PermissionLevel.READ_ONLY,
            ActionType.API_CALL: PermissionLevel.READ_WRITE,
        }
        assert all(isinstance(k, ActionType) for k in restored["permissions"])
        assert all(isinstance(v, PermissionLevel) for v in restored["permissions"].values())

    def test_wake_accepts_legacy_repr_keys(self):
        """A state file written with "ActionType.FILE_READ" keys still wakes with its permissions"""
        from agent_control_plane.agent_kernel import PermissionLevel

        manager = HibernationManager(HibernationConfig(storage_path=tempfile.mkdtemp()))
        metadata = manager.hibernate_agent("test-agent", self._make_context())

        # Rewrite the file the way releases before the fix did
        with open(metadata.state_file_path) as f:
            data = json.load(f)
        data["permissions"] = {"ActionType.FILE_READ": 1, "ActionType.API_CALL": 2}
        with open(metadata.state_file_path, "w") as f:
            json.dump(data, f)

        restored = manager.wake_agent("test-agent")

        assert restored["permissions"] == {
            ActionType.FILE_READ: PermissionLevel.READ_ONLY,
            ActionType.API_CALL: PermissionLevel.READ_WRITE,
        }

    @pytest.mark.parametrize("bad_permissions", [
        {"not_an_action": 1},
        {"ActionType.NOT_AN_ACTION": 1},
        {"file_read": 99},
    ])
    def test_wake_rejects_unknown_permission_entries(self, bad_permissions):
        """An unknown action or level raises instead of silently narrowing permissions"""
        manager = HibernationManager(HibernationConfig(storage_path=tempfile.mkdtemp()))
        metadata = manager.hibernate_agent("test-agent", self._make_context())

        with open(metadata.state_file_path) as f:
            data = json.load(f)
        data["permissions"] = bad_permissions
        with open(metadata.state_file_path, "w") as f:
            json.dump(data, f)

        with pytest.raises(ValueError):
            manager.wake_agent("test-agent")
        # Agent stays hibernated so the caller can inspect or repair the file
        assert manager.is_agent_hibernated("test-agent")
        assert manager.agent_states["test-agent"] == HibernationAgentState.HIBERNATED

    def test_idle_detection(self):
        """Test idle agent detection"""
        config = HibernationConfig(
            storage_path=tempfile.mkdtemp(),
            idle_timeout_seconds=1
        )
        manager = HibernationManager(config)
        
        # Record activity
        manager.record_agent_activity("agent-1")
        manager.record_agent_activity("agent-2")
        
        # Wait for idle timeout
        time.sleep(1.5)
        
        # Get idle agents
        idle = manager.get_idle_agents()
        
        assert "agent-1" in idle
        assert "agent-2" in idle
    
    def test_statistics(self):
        """Test hibernation statistics"""
        config = HibernationConfig(storage_path=tempfile.mkdtemp())
        manager = HibernationManager(config)
        
        from agent_control_plane.agent_kernel import AgentContext, PermissionLevel
        
        # Hibernate a few agents
        for i in range(3):
            agent_context = AgentContext(
                agent_id=f"test-agent-{i}",
                session_id=f"test-session-{i}",
                created_at=datetime.now(),
                permissions={ActionType.FILE_READ: PermissionLevel.READ_ONLY}
            )
            manager.hibernate_agent(f"test-agent-{i}", agent_context)
        
        stats = manager.get_statistics()
        
        assert stats["total_hibernated_agents"] == 3
        assert stats["total_state_size_bytes"] > 0


class TestControlPlaneHibernation:
    """Test hibernation integration with AgentControlPlane"""
    
    def test_enable_hibernation(self):
        """Test enabling hibernation in control plane"""
        config = HibernationConfig(storage_path=tempfile.mkdtemp())
        
        cp = AgentControlPlane(
            enable_hibernation=True,
            hibernation_config=config
        )
        
        assert cp.hibernation_enabled is True
        assert cp.hibernation_manager is not None
    
    def test_hibernate_agent_via_control_plane(self):
        """Test hibernating agent through control plane"""
        config = HibernationConfig(storage_path=tempfile.mkdtemp())
        
        cp = AgentControlPlane(
            enable_hibernation=True,
            hibernation_config=config
        )
        
        # Create agent
        agent_context = create_standard_agent(cp, "test-agent")
        
        # Hibernate
        metadata = cp.hibernate_agent(
            agent_context.agent_id,
            agent_context,
            caas_pointer="context://test"
        )
        
        assert metadata.agent_id == agent_context.agent_id
        assert cp.is_agent_hibernated(agent_context.agent_id)
        
        # Wake
        restored = cp.wake_agent(agent_context.agent_id)
        
        assert restored["agent_id"] == agent_context.agent_id
        assert not cp.is_agent_hibernated(agent_context.agent_id)
    
    def test_hibernate_idle_agents(self):
        """Test automatic hibernation of idle agents"""
        config = HibernationConfig(
            storage_path=tempfile.mkdtemp(),
            idle_timeout_seconds=1
        )
        
        cp = AgentControlPlane(
            enable_hibernation=True,
            hibernation_config=config
        )
        
        # Create agents
        agent1 = create_standard_agent(cp, "agent-1")
        agent2 = create_standard_agent(cp, "agent-2")
        
        # Record activity - this tracks them in the hibernation manager
        cp.record_agent_activity(agent1.agent_id)
        cp.record_agent_activity(agent2.agent_id)
        
        # Agents are in kernel.active_sessions
        assert agent1.session_id in cp.kernel.active_sessions
        assert agent2.session_id in cp.kernel.active_sessions
        
        # Wait for idle
        time.sleep(1.5)
        
        # Get idle agents (should find them)
        idle = cp.hibernation_manager.get_idle_agents()
        assert len(idle) == 2
        
        # Manually hibernate for testing (automatic hibernation requires session lookup)
        cp.hibernate_agent(agent1.agent_id, agent1)
        cp.hibernate_agent(agent2.agent_id, agent2)
        
        # Verify hibernation
        assert cp.is_agent_hibernated(agent1.agent_id)
        assert cp.is_agent_hibernated(agent2.agent_id)
    
    def test_wake_reregisters_session_with_restored_permissions(self):
        """After hibernate_idle_agents removes the session, wake puts it back"""
        config = HibernationConfig(
            storage_path=tempfile.mkdtemp(),
            idle_timeout_seconds=1
        )
        cp = AgentControlPlane(
            enable_hibernation=True,
            hibernation_config=config
        )
        agent = cp.create_agent(
            "test-agent",
            permissions={ActionType.FILE_READ: PermissionLevel.READ_WRITE},
        )
        cp.record_agent_activity(agent.agent_id)
        time.sleep(1.2)

        hibernated = cp.hibernate_idle_agents()
        assert hibernated == [agent.agent_id]
        assert agent.session_id not in cp.kernel.active_sessions

        cp.wake_agent(agent.agent_id)

        restored = cp.kernel.active_sessions[agent.session_id]
        assert restored.agent_id == agent.agent_id
        assert restored.created_at == agent.created_at
        assert restored.permissions == {ActionType.FILE_READ: PermissionLevel.READ_WRITE}
        assert cp.kernel.active_sessions[agent.session_id] is restored

    def _hibernate_idle_agent(self, permissions):
        """Create an agent and hibernate it through hibernate_idle_agents"""
        cp = AgentControlPlane(
            enable_hibernation=True,
            hibernation_config=HibernationConfig(
                storage_path=tempfile.mkdtemp(),
                idle_timeout_seconds=0
            )
        )
        agent = cp.create_agent("test-agent", permissions=permissions)
        cp.record_agent_activity(agent.agent_id)
        assert cp.hibernate_idle_agents() == [agent.agent_id]
        assert agent.session_id not in cp.kernel.active_sessions
        return cp, agent

    def _wider_copy(self, agent):
        """A context for the same session that also claims code execution"""
        return AgentContext(
            agent_id=agent.agent_id,
            session_id=agent.session_id,
            created_at=agent.created_at,
            permissions={
                ActionType.FILE_READ: PermissionLevel.READ_ONLY,
                ActionType.CODE_EXECUTION: PermissionLevel.ADMIN,
            },
        )

    def test_execute_action_checks_restored_session_after_wake(self):
        """After a wake, the caller's context cannot grant what the restored session lacks"""
        cp, agent = self._hibernate_idle_agent({ActionType.FILE_READ: PermissionLevel.READ_ONLY})
        cp.wake_agent(agent.agent_id)

        # The context kept from before the hibernation still works
        result = cp.execute_action(agent, ActionType.FILE_READ, {"path": "/data/test.txt"})
        assert result["success"] is True

        # A context that names another agent cannot use the session
        borrowed = AgentContext(
            agent_id="other-agent",
            session_id=agent.session_id,
            created_at=agent.created_at,
            permissions={ActionType.FILE_READ: PermissionLevel.READ_ONLY},
        )
        result = cp.execute_action(borrowed, ActionType.FILE_READ, {"path": "/data/test.txt"})
        assert result["success"] is False
        assert result["status"] == "denied"

        # A context that claims more than was hibernated gains nothing
        result = cp.execute_action(
            self._wider_copy(agent), ActionType.CODE_EXECUTION, {"code": "print(1)"}
        )
        assert result["success"] is False
        assert result["status"] == "denied"

        # A context that claims less stays narrow
        narrower = AgentContext(
            agent_id=agent.agent_id,
            session_id=agent.session_id,
            created_at=agent.created_at,
            permissions={},
        )
        result = cp.execute_action(narrower, ActionType.FILE_READ, {"path": "/data/test.txt"})
        assert result["success"] is False
        assert result["status"] == "denied"

        # Tightening the restored session also binds the pre-hibernation object
        restored = cp.kernel.active_sessions[agent.session_id]
        restored.permissions[ActionType.FILE_READ] = PermissionLevel.NONE
        result = cp.execute_action(agent, ActionType.FILE_READ, {"path": "/data/test.txt"})
        assert result["success"] is False
        assert result["status"] == "denied"

    def test_wake_keeps_a_session_the_kernel_still_holds(self):
        """A direct hibernate_agent leaves the session live; wake must not widen it"""
        cp = AgentControlPlane(
            enable_hibernation=True,
            hibernation_config=HibernationConfig(storage_path=tempfile.mkdtemp())
        )
        agent = cp.create_agent(
            "test-agent",
            permissions={
                ActionType.FILE_READ: PermissionLevel.READ_ONLY,
                ActionType.CODE_EXECUTION: PermissionLevel.ADMIN,
            },
        )
        cp.hibernate_agent(agent.agent_id, agent)

        # Revoked while the state file still grants it
        agent.permissions[ActionType.CODE_EXECUTION] = PermissionLevel.NONE
        cp.wake_agent(agent.agent_id)

        session = cp.kernel.active_sessions[agent.session_id]
        assert session is agent
        result = cp.execute_action(session, ActionType.CODE_EXECUTION, {"code": "print(1)"})
        assert result["success"] is False
        assert result["status"] == "denied"
        result = cp.execute_action(session, ActionType.FILE_READ, {"path": "/data/test.txt"})
        assert result["success"] is True

    def test_failed_wake_keeps_record_and_can_be_retried(self):
        """A wake that cannot rebuild the session leaves the agent hibernated"""
        cp, agent = self._hibernate_idle_agent({ActionType.FILE_READ: PermissionLevel.READ_ONLY})
        state_file = cp.hibernation_manager.hibernated_agents[agent.agent_id].state_file_path
        with open(state_file) as f:
            original = f.read()

        # A state file the session cannot be rebuilt from
        data = json.loads(original)
        del data["created_at"]
        with open(state_file, "w") as f:
            json.dump(data, f)

        with pytest.raises(KeyError):
            cp.wake_agent(agent.agent_id)

        # Nothing was installed and the record is still there
        assert cp.is_agent_hibernated(agent.agent_id)
        assert cp.hibernation_manager.agent_states[agent.agent_id] == HibernationAgentState.HIBERNATED
        assert agent.session_id not in cp.kernel.active_sessions

        # Repair the file and wake again
        with open(state_file, "w") as f:
            f.write(original)
        cp.wake_agent(agent.agent_id)

        assert not cp.is_agent_hibernated(agent.agent_id)
        restored = cp.kernel.active_sessions[agent.session_id]
        assert restored.permissions == {ActionType.FILE_READ: PermissionLevel.READ_ONLY}
        result = cp.execute_action(agent, ActionType.FILE_READ, {"path": "/data/test.txt"})
        assert result["success"] is True
        result = cp.execute_action(
            self._wider_copy(agent), ActionType.CODE_EXECUTION, {"code": "print(1)"}
        )
        assert result["success"] is False
        assert result["status"] == "denied"

    @pytest.mark.parametrize("field", ["agent_id", "session_id"])
    def test_wake_rejects_state_file_for_another_session(self, field):
        """A state file that names another agent or session is not installed"""
        cp, agent = self._hibernate_idle_agent({ActionType.FILE_READ: PermissionLevel.READ_ONLY})
        other = cp.create_agent(
            "other-agent",
            permissions={ActionType.FILE_READ: PermissionLevel.READ_ONLY},
        )
        state_file = cp.hibernation_manager.hibernated_agents[agent.agent_id].state_file_path
        with open(state_file) as f:
            data = json.load(f)
        data[field] = getattr(other, field)
        data["permissions"] = {}
        with open(state_file, "w") as f:
            json.dump(data, f)

        with pytest.raises(ValueError, match="does not belong"):
            cp.wake_agent(agent.agent_id)

        assert cp.kernel.active_sessions[other.session_id] is other
        assert agent.session_id not in cp.kernel.active_sessions
        assert cp.is_agent_hibernated(agent.agent_id)

    def test_concurrent_wake_restores_the_record_once(self):
        """A second wake of the same agent is refused while the first is in progress"""
        cp, agent = self._hibernate_idle_agent({ActionType.FILE_READ: PermissionLevel.READ_ONLY})
        manager = cp.hibernation_manager
        deserialize = manager.deserialize_agent_state
        first_reading = threading.Event()
        release_first = threading.Event()

        def slow_deserialize(state):
            # Hold the first wake part way through; later calls run straight on
            if not first_reading.is_set():
                first_reading.set()
                assert release_first.wait(timeout=5)
            return deserialize(state)

        manager.deserialize_agent_state = slow_deserialize
        errors = []

        def first_wake():
            try:
                cp.wake_agent(agent.agent_id)
            except Exception as e:
                errors.append(e)

        thread = threading.Thread(target=first_wake)
        thread.start()
        try:
            assert first_reading.wait(timeout=5)
            # Twice: a refused wake must not release the first wake's claim
            for _ in range(2):
                with pytest.raises(ValueError, match="already being woken"):
                    cp.wake_agent(agent.agent_id)
            assert agent.session_id not in cp.kernel.active_sessions
        finally:
            release_first.set()
            thread.join(timeout=5)

        assert errors == []
        assert not cp.is_agent_hibernated(agent.agent_id)
        restored = cp.kernel.active_sessions[agent.session_id]
        assert restored.permissions == {ActionType.FILE_READ: PermissionLevel.READ_ONLY}

        # The record is gone, so a later wake cannot put the session back again
        with pytest.raises(ValueError, match="is not hibernated"):
            cp.wake_agent(agent.agent_id)
        assert cp.kernel.active_sessions[agent.session_id] is restored

    def test_time_travel_snapshot_uses_enum_value_keys(self):
        """The time-travel state snapshot writes the same key form as hibernation"""
        from agent_control_plane import TimeTravelConfig

        cp = AgentControlPlane(
            enable_time_travel=True,
            time_travel_config=TimeTravelConfig(enable_state_snapshots=True)
        )
        agent = create_standard_agent(cp, "test-agent")

        cp.capture_agent_state_snapshot(agent.agent_id, agent)

        snapshot = cp.time_travel_debugger.state_snapshots[agent.agent_id][-1]
        permissions = snapshot["state"]["permissions"]
        assert permissions
        assert set(permissions) <= {a.value for a in ActionType}
        assert not any(k.startswith("ActionType.") for k in permissions)

    def test_hibernation_disabled(self):
        """Test that hibernation methods fail when disabled"""
        cp = AgentControlPlane(enable_hibernation=False)
        
        agent_context = create_standard_agent(cp, "test-agent")
        
        with pytest.raises(RuntimeError, match="Hibernation is not enabled"):
            cp.hibernate_agent(agent_context.agent_id, agent_context)
        
        with pytest.raises(RuntimeError, match="Hibernation is not enabled"):
            cp.wake_agent(agent_context.agent_id)
    
    def test_hibernation_statistics(self):
        """Test getting hibernation statistics"""
        config = HibernationConfig(storage_path=tempfile.mkdtemp())
        
        cp = AgentControlPlane(
            enable_hibernation=True,
            hibernation_config=config
        )
        
        # Create and hibernate agents
        for i in range(3):
            agent = create_standard_agent(cp, f"agent-{i}")
            cp.hibernate_agent(agent.agent_id, agent)
        
        stats = cp.get_hibernation_statistics()
        
        assert stats["total_hibernated_agents"] == 3
        assert stats["total_state_size_bytes"] > 0
        
        # Test with hibernation disabled
        cp_disabled = AgentControlPlane(enable_hibernation=False)
        stats_disabled = cp_disabled.get_hibernation_statistics()
        
        assert stats_disabled["enabled"] is False


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
