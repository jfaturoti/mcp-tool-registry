# Control map

How the registry's controls line up with common frameworks. This is my mapping for reference, not an
attestation; check identifiers against the current version of each framework before citing them in an audit.

| Registry control | NIST AI RMF 1.0 | ISO/IEC 42001 (Annex A) | OWASP Top 10 for LLM Applications (2025) | MITRE ATLAS | NIST SP 800-53 Rev. 5 |
|---|---|---|---|---|---|
| Inventory of approved servers, owners and tools | GOVERN 1.6 (AI system inventory) | A.4 resources for AI systems | | | CM-8 component inventory |
| Pinning by version, digest or hash | MAP 4.1, MANAGE 3.1 (third-party components) | A.10 third-party relationships | LLM03 Supply Chain | AML.T0010 ML supply chain compromise | SR-3, SR-4, CM-14 |
| Trusted publisher list | GOVERN 6.1 (third-party policies) | A.10 | LLM03 Supply Chain | AML.T0010 | SR-6, SA-9 |
| Tool-poisoning scan | MEASURE 2.7 (security and resilience) | A.6 AI system life cycle | LLM01 Prompt Injection | AML.T0051 LLM prompt injection | SI-10, SI-3 |
| Requested-tool subset, blocked extras | MEASURE 2.7, MANAGE 2.4 | A.9 use of AI systems | LLM06 Excessive Agency | | AC-6 least privilege, CM-7 |
| Egress and data-class rules | MEASURE 2.10 (privacy) | A.7 data for AI systems | LLM02 Sensitive Information Disclosure | | AC-4, SC-7 |
| Team and security approval, no self-approval | GOVERN 2.1 (roles), MAP 3.5 (human oversight) | A.3 internal organization | | | AC-5 separation of duties, CM-3 |
| Drift checks on updates | MANAGE 4.1 (post-deployment monitoring) | A.6 | LLM03 Supply Chain | AML.T0010 | CM-3, CM-6 |
| Client config drift scan | MANAGE 4.1 | A.9 | LLM06 Excessive Agency | | CM-7(5) authorized software, CA-7 |
| Expiry, renewal and access review | GOVERN 1.5 (ongoing review) | A.6 | | | AC-2(3), CA-7 |
| Hash-chained audit log | GOVERN 4.2 (documentation) | A.6 | | | AU-9, AU-10 |
