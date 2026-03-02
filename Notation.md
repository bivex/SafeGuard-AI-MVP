Below is a formal specification in **Z Notation** for the **SafeGuard AI** system, specifically focusing on the **RBAC for Agents** and **Security Middleware** capabilities identified in the Gap Analysis Reports.

This specification defines the state, operations, and safety invariants required to implement the "Security Layer for AI Agents" (Opportunity #1).

---

# Formal Specification: SafeGuard AI Security Middleware

## 1. Basic Types & Given Sets
We define the fundamental sets required for the system. These correspond to the entities identified in the Gap Analysis (Agents, Users, Resources, Actions).

```z
[AGENT_ID, USER_ID, ROLE, RESOURCE, ACTION, REQUEST_ID, LOG_ID]

RISK_LEVEL ::= Low | Medium | High | Destructive
DECISION ::= Allow | Deny | PendingApproval
STATUS ::= Active | Suspended | Terminated
```

## 2. State Schema
The `SafeGuardState` schema captures the current configuration of the system, including registered agents, RBAC policies, pending human approvals, and the audit log.

```z
SafeGuardState ==
  [
    agents : AGENT_ID \rightarrow (ROLE \times STATUS)
    policies : ROLE \rightarrow (RESOURCE \leftrightarrow ACTION)
    riskMatrix : (RESOURCE \times ACTION) \rightarrow RISK_LEVEL
    pendingRequests : REQUEST_ID \rightarrow (AGENT_ID \times RESOURCE \times ACTION)
    approvals : REQUEST_ID \rightarrow USER_ID
    auditLog : seq (LOG_ID \times AGENT_ID \times ACTION \times DECISION \times TIME)
    nextReqId : REQUEST_ID
    nextLogId : LOG_ID
    systemStatus : STATUS
  ]
```

**Invariant Constraints (within State):**
*   Every agent must have a valid role.
*   Pending requests must eventually be resolved (not formally provable here, but implied by process).
*   `systemStatus` must be `Active` for operations to proceed.

## 3. Initialization
The system starts with no agents, no policies, and an empty log.

```z
InitSafeGuard ==
  SafeGuardState'
  where
    agents' = \emptyset
    policies' = \emptyset
    riskMatrix' = \emptyset
    pendingRequests' = \emptyset
    approvals' = \emptyset
    auditLog' = \langle \rangle
    nextReqId' = 0
    nextLogId' = 0
    systemStatus' = Active
```

## 4. Core Operations

### 4.1 Register Agent
Registers a new AI agent with a specific role (e.g., `FinanceAgent`, `ReadOnlyAgent`).

```z
RegisterAgent ==
  \Delta SafeGuardState
  agentId? : AGENT_ID
  role? : ROLE
  where
    systemStatus = Active
    agentId? \notin \dom agents
    agents' = agents \cup \{ agentId? \mapsto (role?, Active) \}
    policies' = policies
    pendingRequests' = pendingRequests
    auditLog' = auditLog \cat \langle (nextLogId', agentId?, Register, Allow, NOW) \rangle
    nextLogId' = nextLogId + 1
    nextReqId' = nextReqId
    systemStatus' = systemStatus
```

### 4.2 Define Policy (RBAC Configuration)
Defines which Actions on Resources are allowed for a specific Role. This addresses the "Permission boundaries" requirement.

```z
DefinePolicy ==
  \Delta SafeGuardState
  role? : ROLE
  resource? : RESOURCE
  action? : ACTION
  where
    systemStatus = Active
    policies' = policies \oplus \{ role? \mapsto (policies(role?) \cup \{ resource? \mapsto action? \}) \}
    agents' = agents
    pendingRequests' = pendingRequests
    auditLog' = auditLog
    nextReqId' = nextReqId
    nextLogId' = nextLogId
    systemStatus' = systemStatus
```

### 4.3 Set Risk Matrix (Safety Configuration)
Defines which actions are considered `Destructive` or `High` risk, triggering Human-in-the-Loop workflows. This addresses Gap #1 (Safety-First).

```z
SetRiskLevel ==
  \Delta SafeGuardState
  resource? : RESOURCE
  action? : ACTION
  risk? : RISK_LEVEL
  where
    systemStatus = Active
    riskMatrix' = riskMatrix \oplus \{ (resource?, action?) \mapsto risk? \}
    agents' = agents
    policies' = policies
    pendingRequests' = pendingRequests
    auditLog' = auditLog
    nextReqId' = nextReqId
    nextLogId' = nextLogId
    systemStatus' = systemStatus
```

### 4.4 Intercept Request (Core Security Logic)
This operation is invoked by the Middleware Proxy before any tool/database execution. It evaluates RBAC and Risk.

```z
InterceptRequest ==
  \Delta SafeGuardState
  agentId? : AGENT_ID
  resource? : RESOURCE
  action? : ACTION
  decision! : DECISION
  requestId! : REQUEST_ID
  where
    systemStatus = Active
    agentId? \in \dom agents
    agents(agentId?).2 = Active
    requestId! = nextReqId
    nextReqId' = nextReqId + 1
    
    -- Logic Branching
    (
      -- Case 1: Destructive/High Risk -> Force Pending
      (riskMatrix(resource?, action?) \in \{High, Destructive\}) \Rightarrow
      (
        decision! = PendingApproval
        pendingRequests' = pendingRequests \cup \{ requestId! \mapsto (agentId?, resource?, action?) \}
      )
      \land
      -- Case 2: RBAC Check -> Allow or Deny
      (riskMatrix(resource?, action?) = Low) \Rightarrow
      (
        (action? \in ran (policies(agents(agentId?).1)(resource?))) \Rightarrow
        (
          decision! = Allow
          pendingRequests' = pendingRequests
        )
        \land
        (action? \notin ran (policies(agents(agentId?).1)(resource?))) \Rightarrow
        (
          decision! = Deny
          pendingRequests' = pendingRequests
        )
      )
    )
    
    -- Audit Logging is mandatory for all interceptions
    auditLog' = auditLog \cat \langle (nextLogId', agentId?, action?, decision!, NOW) \rangle
    nextLogId' = nextLogId + 1
    agents' = agents
    policies' = policies
    riskMatrix' = riskMatrix
    approvals' = approvals
    systemStatus' = systemStatus
```

### 4.5 Human Approval (Human-in-the-Loop)
Allows a authorized user to approve a pending request (e.g., via Slack/Email integration).

```z
ApproveRequest ==
  \Delta SafeGuardState
  requestId? : REQUEST_ID
  userId? : USER_ID
  where
    systemStatus = Active
    requestId? \in \dom pendingRequests
    approvals' = approvals \cup \{ requestId? \mapsto userId? \}
    pendingRequests' = pendingRequests \setminus \{ requestId? \}
    agents' = agents
    policies' = policies
    riskMatrix' = riskMatrix
    auditLog' = auditLog \cat \langle (nextLogId', pendingRequests(requestId?).1, Approve, Allow, NOW) \rangle
    nextLogId' = nextLogId + 1
    nextReqId' = nextReqId
    systemStatus' = systemStatus
```

### 4.6 Emergency Kill Switch
Immediately suspends all agents. Addresses the "Emergency Kill Switch" capability in Gap Analysis v2.

```z
EmergencyStop ==
  \Delta SafeGuardState
  where
    systemStatus = Active
    systemStatus' = Suspended
    agents' = \{ id : \dom agents \bullet id \mapsto (agents(id).1, Suspended) \}
    pendingRequests' = \emptyset
    auditLog' = auditLog \cat \langle (nextLogId', System, EmergencyStop, Deny, NOW) \rangle
    nextLogId' = nextLogId + 1
    nextReqId' = nextReqId
    policies' = policies
    riskMatrix' = riskMatrix
    approvals' = approvals
```

## 5. Safety Invariants
These properties must hold true at all times to ensure the system meets the "SafeGuard" requirements.

```z
SafetyInvariant ==
  SafeGuardState
  where
    -- No destructive action is executed without approval
    \forall req : \dom pendingRequests \bullet
      let (agent, res, act) = pendingRequests(req) @
      riskMatrix(res, act) \in \{High, Destructive\}
    
    -- No agent can act if system is suspended
    systemStatus = Suspended \Rightarrow \forall id : \dom agents \bullet agents(id).2 = Suspended
    
    -- Audit Log is immutable (append only)
    \forall i, j : \dom auditLog \bullet i < j \Rightarrow auditLog(i).1 < auditLog(j).1
```

## 6. Developer Implementation Notes

Based on the Z specification and the Gap Analysis Reports:

1.  **Interception Layer (`InterceptRequest`)**:
    *   Implement this as a **Proxy Pattern** (Python/Go middleware).
    *   Must sit between the Agent Framework (LangChain/n8n) and the Tool/DB.
    *   **Latency:** Must be asynchronous for `PendingApproval` states to avoid blocking the agent thread indefinitely.

2.  **Risk Matrix (`SetRiskLevel`)**:
    *   Default configuration should mark `DELETE`, `DROP`, `TRANSFER` as `Destructive`.
    *   This addresses the **"Replit AI agent wiped database"** incident (452K views).

3.  **Audit Log (`auditLog`)**:
    *   Must support **Natural Language Explanations** (as per v2 Core Capabilities).
    *   Extend `LOG_ID` schema to include `explanation: STRING`.
    *   Export to SIEM (Phase 2 Enterprise).

4.  **Human-in-the-Loop (`ApproveRequest`)**:
    *   Integrate with Slack/Email webhooks.
    *   The `userId?` must be verified via OAuth before calling `ApproveRequest`.

5.  **Kill Switch (`EmergencyStop`)**:
    *   Must be accessible via a separate, highly authenticated API endpoint.
    *   Should invalidate API keys/tokens associated with agents immediately.

## 7. Validation Against Gap Analysis

| Requirement | Z Specification Component | Gap Analysis Source |
| :--- | :--- | :--- |
| **RBAC for Agents** | `agents`, `policies`, `DefinePolicy` | v2 Phase 2: "RBAC for agents" |
| **Destructive Detection** | `riskMatrix`, `InterceptRequest` (High/Destructive) | v2 Core Capabilities: "Destructive operation detection" |
| **Human Oversight** | `pendingRequests`, `ApproveRequest` | v1 Gap #3: "Human-in-the-Loop Supervisor" |
| **Audit Logging** | `auditLog` | v2 Core Capabilities: "Audit logging" |
| **Kill Switch** | `EmergencyStop`, `systemStatus` | v2 Core Capabilities: "Emergency kill switch" |
| **Middleware Proxy** | `InterceptRequest` (Entry Point) | v2 Executive Summary: "Security middleware" |

---
*End of Formal Specification*
