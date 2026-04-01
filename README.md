# SafeGuard AI MVP

A security layer for AI agents with RBAC (Role-Based Access Control) and security middleware.

## Overview

SafeGuard AI provides formal security specifications for controlling AI agent behavior through:

- **RBAC for Agents** - Role-based access control policies for AI agents
- **Security Middleware** - Request filtering, risk assessment, and approval workflows
- **Audit Logging** - Complete audit trail of agent actions

## Specification

The system is specified in Z Notation (see `Notation.md`) covering:

- Agent registration and lifecycle management
- Policy-based authorization with risk levels (Low / Medium / High / Destructive)
- Human-in-the-loop approval workflows for high-risk actions
- Comprehensive audit logging

## Status

Work in progress. See `Notation.md` for the formal specification.

## License

See [LICENSE](LICENSE) for details.
