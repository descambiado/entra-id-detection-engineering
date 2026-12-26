# Entra ID Detection Engineering

![GitHub Repo stars](https://img.shields.io/github/stars/descambiado/entra-id-detection-engineering?style=flat&color=blue)
![GitHub last commit](https://img.shields.io/github/last-commit/descambiado/entra-id-detection-engineering?style=flat)
![Azure-Sentinel PRs merged](https://img.shields.io/badge/Azure--Sentinel%20PRs%20merged-31-brightgreen?style=flat)
![Elastic rules merged](https://img.shields.io/badge/Elastic%20rules%20merged-3-brightgreen?style=flat)
![Detections](https://img.shields.io/badge/detections-33-orange?style=flat)
![MITRE techniques](https://img.shields.io/badge/MITRE%20techniques-12-red?style=flat)

Detection content for Microsoft Entra ID (Azure AD) threat scenarios - KQL hunting queries for Microsoft Sentinel and vendor-neutral SIGMA rules covering the full identity attack lifecycle.

Built by a SOC analyst who learned security from the attacker side first.

---

## Why this repo exists

Most detection content is written by people who read about attacks. This content is written by someone who understands how they actually work - the evasion logic, the timing, the operational security mistakes attackers make, and why standard detections miss them.

The focus is **Entra ID** because it is the single most targeted component in modern enterprise intrusions. Compromising identity in a cloud-first environment is equivalent to owning the network in an on-prem environment. Every detection here maps to a real technique observed in post-compromise activity from threat groups including Storm-0558, Midnight Blizzard, and AiTM phishing campaigns.

---

## MITRE ATT&CK Coverage

| Technique | Name | Detections |
|-----------|------|------------|
| T1528 | Steal Application Access Token | [OAuth consent to high-risk permission](detections/credential-access/oauth-consent-high-risk-permission.md), [High-privilege app role assigned to SP](detections/persistence/application-app-role-assigned-high-privilege.md), [SP credential addition followed by immediate sign-in](detections/credential-access/service-principal-credential-then-signin.md), [OAuth application redirect URI modified](detections/credential-access/application-redirect-uri-modified.md) |
| T1539 | Steal Web Session Cookie | [Anomalous token issuance after AiTM](detections/credential-access/anomalous-token-issuance-aitm.md) |
| T1550 | Use Alternate Authentication Material | [Anomalous token issuance after AiTM](detections/credential-access/anomalous-token-issuance-aitm.md) |
| T1556.006 | Modify Authentication Process: Multi-Factor Authentication | [MFA registration from unseen IP](detections/persistence/mfa-registration-from-unseen-ip.md), [Admin MFA registration for user](detections/persistence/admin-mfa-registration-for-user.md), [Authentication methods policy modified](detections/persistence/authentication-methods-policy-modified.md), [Temporary Access Pass created for user](detections/persistence/temporary-access-pass-created.md), [MFA disabled then sign-in from unseen IP](detections/persistence/mfa-disabled-then-signin-unseen-ip.md), [Break-glass account credentials or MFA modified](detections/persistence/break-glass-account-credentials-modified.md) |
| T1556.009 | Modify Authentication Process: Conditional Access | [Conditional Access policy exclusion added](detections/defense-evasion/conditional-access-policy-exclusion-added.md) |
| T1098 | Account Manipulation | [Cross-tenant access setting modified](detections/persistence/cross-tenant-access-setting-modified.md), [Sign-in from new country with sensitive operation](detections/privilege-escalation/sign-in-new-country-sensitive-operation.md), [Temporary Access Pass created for user](detections/persistence/temporary-access-pass-created.md), [Guest user type changed to member](detections/persistence/guest-user-type-changed-to-member.md), [Break-glass account credentials or MFA modified](detections/persistence/break-glass-account-credentials-modified.md) |
| T1098.001 | Additional Cloud Credentials | [SP credential addition by non-historical actor](detections/persistence/service-principal-credential-addition-nonhistorical.md), [SP credential addition followed by immediate sign-in](detections/credential-access/service-principal-credential-then-signin.md), [Service principal owner added](detections/persistence/service-principal-owner-added.md), [SP credential added by freshly privileged user](detections/persistence/fresh-role-granted-actor-sp-credential-added.md), [Federated identity credential added to SP](detections/persistence/service-principal-federated-identity-credential-added.md) |
| T1098.003 | Additional Cloud Roles | [Guest user added to privileged role](detections/privilege-escalation/guest-user-added-to-privileged-role.md), [Bulk role assignments in short window](detections/privilege-escalation/bulk-role-assignments.md), [Directory role assigned outside PIM](detections/privilege-escalation/directory-role-assigned-outside-pim.md), [High-privilege app role assigned to SP](detections/persistence/application-app-role-assigned-high-privilege.md), [Privileged role assigned to newly created account](detections/persistence/privileged-role-assigned-to-new-account.md), [Role-assignable group created](detections/privilege-escalation/role-assignable-group-created.md), [Member or owner added to a new role-assignable group](detections/privilege-escalation/member-added-to-new-role-assignable-group.md), [Break-glass account role or group membership changed](detections/persistence/break-glass-account-role-or-group-membership-changed.md) |
| T1136.003 | Create Account: Cloud Account | [Privileged role assigned to newly created account](detections/persistence/privileged-role-assigned-to-new-account.md) |
| T1078.004 | Valid Accounts: Cloud Accounts | [Sign-in from new country with sensitive operation](detections/privilege-escalation/sign-in-new-country-sensitive-operation.md), [PIM activation outside business hours](detections/defense-evasion/pim-activation-outside-business-hours.md), [Workload identity sign-in from new country](detections/credential-access/workload-identity-sign-in-new-country.md), [MFA disabled then sign-in from unseen IP](detections/persistence/mfa-disabled-then-signin-unseen-ip.md), [Break-glass account sign-in detected](detections/persistence/break-glass-account-sign-in.md) |
| T1562.001 | Impair Defenses: Disable or Modify Tools | [Named location deleted or modified](detections/defense-evasion/named-location-deleted-or-modified.md), [Conditional Access policy disabled or deleted](detections/defense-evasion/conditional-access-policy-disabled.md) |
| T1484.002 | Domain Trust Modification | [Federated domain added to tenant](detections/defense-evasion/federated-domain-added.md) |

---

## Detection Index

### Credential Access

| Detection | Platform | Severity | PR |
|-----------|----------|----------|----|
| [OAuth consent to high-risk permission](detections/credential-access/oauth-consent-high-risk-permission.md) | Sentinel + SIGMA | High | [Azure-Sentinel#14276](https://github.com/Azure/Azure-Sentinel/pull/14276) |
| [OAuth consent to high-risk permission scope (90-day baseline)](detections/credential-access/oauth-consent-high-risk-permission-scope.md) | Sentinel | High | [Azure-Sentinel#14276](https://github.com/Azure/Azure-Sentinel/pull/14276) |
| [Anomalous token issuance after AiTM](detections/credential-access/anomalous-token-issuance-aitm.md) | Sentinel | High | [Azure-Sentinel#14276](https://github.com/Azure/Azure-Sentinel/pull/14276) |
| [Workload identity sign-in from new country](detections/credential-access/workload-identity-sign-in-new-country.md) | Sentinel | Medium | [Azure-Sentinel#14281](https://github.com/Azure/Azure-Sentinel/pull/14281) |
| [SP credential addition followed by immediate sign-in](detections/credential-access/service-principal-credential-then-signin.md) | Sentinel | High | [Azure-Sentinel#14299](https://github.com/Azure/Azure-Sentinel/pull/14299) |
| [OAuth application redirect URI modified](detections/credential-access/application-redirect-uri-modified.md) | Sentinel + SIGMA + Elastic | Medium | [Azure-Sentinel#14307](https://github.com/Azure/Azure-Sentinel/pull/14307), [Elastic#6168](https://github.com/elastic/detection-rules/pull/6168) |

### Persistence

| Detection | Platform | Severity | PR |
|-----------|----------|----------|----|
| [MFA registration from unseen IP](detections/persistence/mfa-registration-from-unseen-ip.md) | Sentinel | Medium | [Azure-Sentinel#14262](https://github.com/Azure/Azure-Sentinel/pull/14262) |
| [Admin registered MFA method for another user](detections/persistence/admin-mfa-registration-for-user.md) | Sentinel + SIGMA | High | [Azure-Sentinel#14262](https://github.com/Azure/Azure-Sentinel/pull/14262), [Elastic#6680](https://github.com/elastic/detection-rules/pull/6680) (in review) |
| [Authentication methods policy modified](detections/persistence/authentication-methods-policy-modified.md) | SIGMA | High | Authored here |
| [Cross-tenant access setting modified](detections/persistence/cross-tenant-access-setting-modified.md) | SIGMA | High | Authored here |
| [SP credential addition by non-historical actor](detections/persistence/service-principal-credential-addition-nonhistorical.md) | Sentinel + SIGMA | Medium | [Azure-Sentinel#14276](https://github.com/Azure/Azure-Sentinel/pull/14276) |
| [High-privilege app role assigned to service principal](detections/persistence/application-app-role-assigned-high-privilege.md) | Sentinel + SIGMA | High | [Azure-Sentinel#14281](https://github.com/Azure/Azure-Sentinel/pull/14281) |
| [Privileged role assigned to newly created account](detections/persistence/privileged-role-assigned-to-new-account.md) | Sentinel | High | [Azure-Sentinel#14299](https://github.com/Azure/Azure-Sentinel/pull/14299) |
| [Temporary Access Pass created for user](detections/persistence/temporary-access-pass-created.md) | Sentinel + Elastic | High | [Azure-Sentinel#14299](https://github.com/Azure/Azure-Sentinel/pull/14299), [Elastic#6168](https://github.com/elastic/detection-rules/pull/6168) |
| [Guest user type changed to member](detections/persistence/guest-user-type-changed-to-member.md) | Sentinel + SIGMA + Elastic | Medium | [Azure-Sentinel#14307](https://github.com/Azure/Azure-Sentinel/pull/14307), [Elastic#6168](https://github.com/elastic/detection-rules/pull/6168) |
| [Service principal owner added](detections/persistence/service-principal-owner-added.md) | Sentinel + SIGMA | Medium | [Azure-Sentinel#14307](https://github.com/Azure/Azure-Sentinel/pull/14307) |
| [SP credential added by freshly privileged user](detections/persistence/fresh-role-granted-actor-sp-credential-added.md) | Sentinel | High | [Azure-Sentinel#14311](https://github.com/Azure/Azure-Sentinel/pull/14311) |
| [Federated identity credential added to service principal](detections/persistence/service-principal-federated-identity-credential-added.md) | Sentinel | Medium | [Azure-Sentinel#14311](https://github.com/Azure/Azure-Sentinel/pull/14311) |
| [MFA disabled then sign-in from unseen IP](detections/persistence/mfa-disabled-then-signin-unseen-ip.md) | Sentinel | High | [Azure-Sentinel#14311](https://github.com/Azure/Azure-Sentinel/pull/14311) |
| [Break-glass account sign-in detected](detections/persistence/break-glass-account-sign-in.md) | Sentinel | High | [Azure-Sentinel#14948](https://github.com/Azure/Azure-Sentinel/pull/14948) |
| [Break-glass account credentials or MFA modified](detections/persistence/break-glass-account-credentials-modified.md) | Sentinel | High | [Azure-Sentinel#14948](https://github.com/Azure/Azure-Sentinel/pull/14948) |
| [Break-glass account role or group membership changed](detections/persistence/break-glass-account-role-or-group-membership-changed.md) | Sentinel | High | [Azure-Sentinel#14948](https://github.com/Azure/Azure-Sentinel/pull/14948) |

### Privilege Escalation

| Detection | Platform | Severity | PR |
|-----------|----------|----------|----|
| [Guest user added to privileged Entra ID role](detections/privilege-escalation/guest-user-added-to-privileged-role.md) | Sentinel + SIGMA | High | [Azure-Sentinel#14240](https://github.com/Azure/Azure-Sentinel/pull/14240) |
| [Bulk role assignments in short window](detections/privilege-escalation/bulk-role-assignments.md) | Sentinel | Medium | [Azure-Sentinel#14262](https://github.com/Azure/Azure-Sentinel/pull/14262) |
| [Sign-in from new country with sensitive operation](detections/privilege-escalation/sign-in-new-country-sensitive-operation.md) | Sentinel | High | [Azure-Sentinel#14262](https://github.com/Azure/Azure-Sentinel/pull/14262) |
| [Directory role assigned outside PIM workflow](detections/privilege-escalation/directory-role-assigned-outside-pim.md) | Sentinel | High | [Azure-Sentinel#14281](https://github.com/Azure/Azure-Sentinel/pull/14281) |
| [Role-assignable group created](detections/privilege-escalation/role-assignable-group-created.md) | Sentinel + SIGMA | High | [Azure-Sentinel#14789](https://github.com/Azure/Azure-Sentinel/pull/14789) |
| [Member or owner added to a new role-assignable group](detections/privilege-escalation/member-added-to-new-role-assignable-group.md) | Sentinel + SIGMA | High | [Azure-Sentinel#14789](https://github.com/Azure/Azure-Sentinel/pull/14789) |

### Defense Evasion

| Detection | Platform | Severity | PR |
|-----------|----------|----------|----|
| [Named location deleted or modified](detections/defense-evasion/named-location-deleted-or-modified.md) | Sentinel + SIGMA | Medium | [Azure-Sentinel#14240](https://github.com/Azure/Azure-Sentinel/pull/14240), [Elastic#6691](https://github.com/elastic/detection-rules/pull/6691) (in review) |
| [Conditional Access policy disabled or deleted](detections/defense-evasion/conditional-access-policy-disabled.md) | Sentinel | High | [Azure-Sentinel#14240](https://github.com/Azure/Azure-Sentinel/pull/14240) |
| [PIM role activation outside business hours](detections/defense-evasion/pim-activation-outside-business-hours.md) | Sentinel | Medium | [Azure-Sentinel#14240](https://github.com/Azure/Azure-Sentinel/pull/14240) |
| [Federated domain added to tenant (Golden SAML)](detections/defense-evasion/federated-domain-added.md) | Sentinel | High | [Azure-Sentinel#14240](https://github.com/Azure/Azure-Sentinel/pull/14240) |
| [Conditional Access policy exclusion added](detections/defense-evasion/conditional-access-policy-exclusion-added.md) | Sentinel | Medium | [Azure-Sentinel#14789](https://github.com/Azure/Azure-Sentinel/pull/14789) |

---

## Methodology

Every detection in this repo follows the same process:

1. **Start from the attacker objective** - what does the attacker need to accomplish, and what is the minimum footprint to do it?
2. **Find the seam** - Entra ID always logs the action. The question is whether standard detections are looking at the right field, the right correlation window, or the right baseline.
3. **Build a baseline** - anomaly beats signature. A sign-in from a new country is noise. A sign-in from a new country *followed by a privileged operation within one hour* is signal.
4. **Validate the gap** - before writing, search the target repo for existing coverage, open pull requests included. One draft rule here was withdrawn after that check found an open PR already covering it, and the evidence folder records the corrections to our own merged work.
5. **Reduce noise deliberately** - a detection that fires on everything is useless. Every query here has a specific threshold, correlation window, or filter that makes it actionable.

---

## Contributions

### Azure/Azure-Sentinel (31 PRs merged)

| PR | Description | Status |
|----|-------------|--------|
| [#14173](https://github.com/Azure/Azure-Sentinel/pull/14173) | Entity-based incident triage guide | Merged May 4, 2026 |
| [#14207](https://github.com/Azure/Azure-Sentinel/pull/14207) | Short-window sign-in ASN mismatch detection | Merged May 7, 2026 |
| [#14208](https://github.com/Azure/Azure-Sentinel/pull/14208) | IP failure burst followed by successful sign-in | Merged May 7, 2026 |
| [#14213](https://github.com/Azure/Azure-Sentinel/pull/14213) | Service principal credential addition by rarely observed actor | Merged May 7, 2026 |
| [#14239](https://github.com/Azure/Azure-Sentinel/pull/14239) | Entra ID identity and application threat hunting pack (5 queries) | Merged May 13, 2026 |
| [#14240](https://github.com/Azure/Azure-Sentinel/pull/14240) | Defense weakening and privilege abuse hunting pack (3 queries) | Merged May 26, 2026 |
| [#14262](https://github.com/Azure/Azure-Sentinel/pull/14262) | Cross-source correlation hunting pack (3 queries) | Merged May 19, 2026 |
| [#14276](https://github.com/Azure/Azure-Sentinel/pull/14276) | Token abuse and OAuth consent hunting pack (3 queries) | Merged May 21, 2026 |
| [#14281](https://github.com/Azure/Azure-Sentinel/pull/14281) | Workload identity and privileged role hunting pack (3 queries) | Merged May 21, 2026 |
| [#14299](https://github.com/Azure/Azure-Sentinel/pull/14299) | Post-credential activity hunting pack (3 queries) | Merged May 29, 2026 |
| [#14307](https://github.com/Azure/Azure-Sentinel/pull/14307) | Identity boundary expansion hunting pack (3 queries) | Merged May 28, 2026 |
| [#14311](https://github.com/Azure/Azure-Sentinel/pull/14311) | Attack chain correlation hunting pack (3 queries) | Merged May 26, 2026 |
| [#14334](https://github.com/Azure/Azure-Sentinel/pull/14334) | Fix modifiedProperties displayName in OAuthConsentToHighRiskPermissionScope (bugfix) | Merged May 27, 2026 |
| [#14335](https://github.com/Azure/Azure-Sentinel/pull/14335) | Account takeover hunting pack: device code phishing, new SP + admin consent, bulk password reset (3 queries) | Merged May 27, 2026 |
| [#14336](https://github.com/Azure/Azure-Sentinel/pull/14336) | BadUSB PowerShell Run dialog hunting query (HID injection, DeviceProcessEvents) | Merged May 27, 2026 |
| [#14339](https://github.com/Azure/Azure-Sentinel/pull/14339) | Auth anomaly and privilege abuse hunting pack: legacy auth sign-in, guest initiator, password reset pivot (3 queries) | Merged May 27, 2026 |
| [#14600](https://github.com/Azure/Azure-Sentinel/pull/14600) | BadUSB LOLBIN execution via certutil (Run dialog) | Merged July 3, 2026 |
| [#14789](https://github.com/Azure/Azure-Sentinel/pull/14789) | Entra ID group role assignment hunting pack: role-assignable group creation, member/owner added, CA policy exclusion (3 queries) | Merged July 31, 2026 |
| [#14948](https://github.com/Azure/Azure-Sentinel/pull/14948) | Break-glass account hunting pack: sign-in, credential/MFA change, role or group membership change (3 queries) | Merged August 24, 2026 |
| [#15434](https://github.com/Azure/Azure-Sentinel/pull/15434) | Fix stale hyphen in the app-registration credential operation value (7 files) | Merged October 28, 2026 |
| [#15444](https://github.com/Azure/Azure-Sentinel/pull/15444) | Fix federated identity credential hunting query: app registrations log `Update application` (corrects the partial coverage of #14311, see `evidence/`) | Merged October 28, 2026 |
| [#15517](https://github.com/Azure/Azure-Sentinel/pull/15517) | Tenant policy changes hunting pack: authentication methods policy, default user permissions, device registration policy (3 queries) | Merged November 2, 2026 |
| [#15604](https://github.com/Azure/Azure-Sentinel/pull/15604) | SSH password logon on password-disabled accounts hunting pack (3 queries) | Merged November 27, 2026 |
| [#15624](https://github.com/Azure/Azure-Sentinel/pull/15624) | Analytic rule: Entra ID security defaults disabled | Merged November 27, 2026 |
| [#15660](https://github.com/Azure/Azure-Sentinel/pull/15660) | Two Entra ID analytic rules: cross-tenant sync and authentication strength | Merged November 27, 2026 |
| [#15845](https://github.com/Azure/Azure-Sentinel/pull/15845) | Analytic rule: Entra ID agent identity blueprint created by user (Microsoft Entra Agent ID), tested against real events from my own tenant | Merged December 4, 2026 |
| [#15890](https://github.com/Azure/Azure-Sentinel/pull/15890) | Fix misspelled operation name in the non-compliant sign-in bulk download hunting query (`registeration` corrected to `registration`) | Merged December 7, 2026 |
| [#15910](https://github.com/Azure/Azure-Sentinel/pull/15910) | Fix role assignment matching in six Entra ID hunting queries (operation name without the trailing period, role name read from `Role.DisplayName`, bulk window), tested against real events from my own tenant | Merged December 10, 2026 |
| [#15971](https://github.com/Azure/Azure-Sentinel/pull/15971) | Entra ID hunting pack for SMS authentication ahead of its retirement (2 queries): SMS sign-ins by user and phone methods registered by an administrator, tested against real events from my own tenant | Merged December 15, 2026 |
| [#15958](https://github.com/Azure/Azure-Sentinel/pull/15958) | Fix the IP failure burst followed by successful sign-in hunting query (#14208): the final summarize grouped by dynamic columns, so Log Analytics rejected the query before running it. Tested in a Log Analytics workspace | Merged December 17, 2026 |
| [#16043](https://github.com/Azure/Azure-Sentinel/pull/16043) | Fix the Temporary Access Pass hunting query: include passes created by applications and return one row per pass, tested with AuditLogs from my own tenant | Merged December 22, 2026 |

### elastic/detection-rules (3 rules and 1 fix merged, 2 in review)

| PR | Description | Status |
|----|-------------|--------|
| [#6168](https://github.com/elastic/detection-rules/pull/6168) | Entra ID identity attack rules: TAP creation, guest-to-member, OAuth redirect URI (3 rules) | Merged June 18, 2026 |
| [#6749](https://github.com/elastic/detection-rules/pull/6749) | Rule tuning: fix operation name in Entra ID Application Credential Modified | Merged September 29, 2026 |
| [#6680](https://github.com/elastic/detection-rules/pull/6680) | Entra ID admin-registered MFA method for another user | In review (opened Aug 20, 2026) |
| [#6691](https://github.com/elastic/detection-rules/pull/6691) | Entra ID named location deleted or modified | In review (opened Aug 24, 2026) |

### splunk/security_content (3 detections merged)

Test data for these analytics was merged separately in [splunk/attack_data#1187](https://github.com/splunk/attack_data/pull/1187) (July 6, 2026). Those three events are synthetic, written by hand and not exported from a tenant.

| PR | Description | Status |
|----|-------------|--------|
| [#4091](https://github.com/splunk/security_content/pull/4091) | Azure AD Entra ID identity attack detections: TAP creation, guest-to-member, federated identity credential (3 analytics) | Merged November 3, 2026 |

### SigmaHQ/sigma (2 merged, 5 open, 1 closed)

| PR | Description | Status |
|----|-------------|--------|
| [#6243](https://github.com/SigmaHQ/sigma/pull/6243) | Administrator Changed Authentication Method Of Another User | Open (Aug 20, 2026) |
| [#6247](https://github.com/SigmaHQ/sigma/pull/6247) | Fix: Added Credentials to Existing Application (en-dash character bug on a production 2022 rule, found via this repo's own tenant validation). Later measured to be wrong, see `evidence/sigma-6247-reversed-a-correct-dash.md`; #6294 corrects it | Merged Sep 3, 2026 |
| [#6276](https://github.com/SigmaHQ/sigma/pull/6276) | Add detection for owner added to service principal | Open (Sep 2, 2026) |
| [#6283](https://github.com/SigmaHQ/sigma/pull/6283) | Fix `Initiatied.By`/`Sucess` field-name typos in an existing rule | Closed Oct 22, 2026, superseded by #5993 |
| [#6294](https://github.com/SigmaHQ/sigma/pull/6294) | Fix: app credential rule matched no real event, use fragment match | Open (Sep 13, 2026) |
| [#6330](https://github.com/SigmaHQ/sigma/pull/6330) | Fix: Azure Subscription Permission Elevation rule used Activity Log fields on an Entra ID logsource | Merged Oct 2, 2026 |
| [#6532](https://github.com/SigmaHQ/sigma/pull/6532) | Add detection for tenant authorization policy modified | Open (Oct 27, 2026) |
| [#6533](https://github.com/SigmaHQ/sigma/pull/6533) | Add detection rules for Entra ID cross-tenant access partner added/modified | Open (Oct 27, 2026) |

### Sigma rules (vendor-neutral, authored here)

Several detections in this repo also include a vendor-neutral Sigma version, authored here and never submitted upstream; the canonical copies live in this repository under the relevant `detections/` folders. Separately, two real contributions to SigmaHQ/sigma are tracked in the table above: #6243 is a native rule submission covering the same admin-initiated MFA/security-info-change technique as this repo's `admin-mfa-registration-for-user.md`, written directly against SigmaHQ's own schema rather than copied from here; #6247 is a two-line fix to an existing 2022 rule authored by Microsoft's identity team, found through this repo's own tenant validation work and later found to be wrong by the same method (see `evidence/`), not a rule authored in this repository. #6330 is a merged fix to a different rule.

---

## Evidence

Findings measured against real events in a lab tenant, including the ones that corrected our own earlier work. Each file says what was measured, how, and what was wrong:

- [`evidence/azure-sentinel-14311-federated-credential-wrong-operation.md`](evidence/azure-sentinel-14311-federated-credential-wrong-operation.md): our merged hunting query covered only one of two paths; fixed in Azure-Sentinel #15444.
- [`evidence/sigma-6247-reversed-a-correct-dash.md`](evidence/sigma-6247-reversed-a-correct-dash.md): our own merged SigmaHQ fix made a rule worse; corrected by #6294 (open).
- [`evidence/2026-10-26-reopened-the-6247-finding-nothing-done-in-6-weeks.md`](evidence/2026-10-26-reopened-the-6247-finding-nothing-done-in-6-weeks.md): status check on that finding.
- [`evidence/2026-10-26-conflicting-claim-with-open-sigmahq-pr-6278.md`](evidence/2026-10-26-conflicting-claim-with-open-sigmahq-pr-6278.md): a reviewer was right and our first test was wrong.
- [`evidence/sigma-gap-add-service-principal-credentials.md`](evidence/sigma-gap-add-service-principal-credentials.md): a coverage gap that an open PR already covered; our draft was withdrawn.
- [`evidence/sigma-password-reset-word-order.md`](evidence/sigma-password-reset-word-order.md), [`evidence/CANDIDATES-not-confirmed.md`](evidence/CANDIDATES-not-confirmed.md): candidates and what is still not confirmed.

---

## Author

**descambiado** - SOC Analyst and Detection Engineer. Writing Entra ID identity attack detections across Microsoft Sentinel, Elastic Security, and Splunk, with vendor-neutral Sigma rules authored here.

[github.com/descambiado](https://github.com/descambiado)
