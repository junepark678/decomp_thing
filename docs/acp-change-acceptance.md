# Model changes and workflow acceptance

Model-produced file changes use the shared `AgentFileChange` contract. A change report describes observed bytes; the requesting workflow decides whether those bytes are an acceptable revision after its policy and validation checks.

The former standalone change-set validator and its snapshot/change types had no production or test callers. Removing that unused helper changes no production permission, supported operation, or acceptance decision. New code must use the execution contract and workflow boundaries rather than recreate a separate validator disconnected from acceptance.

Workflow acceptance requires independent reconciliation of reported changes with staged bytes, authorized paths, and before/after hashes. The relevant reconstruction, repair, build, behavior, and release checks retain their existing authority.
