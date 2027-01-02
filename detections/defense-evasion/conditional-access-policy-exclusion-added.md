# Conditional Access Policy Exclusion Added

## Technique
**MITRE ATT&CK**: [T1556.009 - Modify Authentication Process: Conditional Access](https://attack.mitre.org/techniques/T1556/009/)
**Tactic**: Defense Evasion

## What the attacker is doing

An attacker with Conditional Access Administrator or Global Administrator access narrows a policy's scope by adding their own account, a compromised guest account, or a service principal to its exclusion list. This achieves the same practical bypass as disabling the policy, without the state change (`enabled` → `disabled`) that most defenses monitor for, and without interrupting enforcement for every other user in the tenant.

MITRE documents this exact pattern under T1556.009: threat actors, including Scattered Spider, have added trusted locations and exclusions to Conditional Access policies in real intrusions to maintain access after initial compromise.

## Why standard detections miss it

Most Conditional Access monitoring watches for the policy's `state` value flipping between `enabled` and `disabled`. An exclusion added to an otherwise-enabled policy never touches that value, so it passes through that monitoring untouched. This detection compares the policy before and after the change and returns a row only when an exclusion list grows. Plain state transitions are covered by [Conditional Access policy disabled or deleted](conditional-access-policy-disabled.md).

## Detection

### KQL (Microsoft Sentinel)

```kql
let timeframe = 14d;
// Microsoft Graph defines guest types as flags. Audit records can hold the number (63 is all six types),
// while the API uses comma-separated names. Both forms are turned into a list of names.
let GuestTypes = (value:dynamic) {
    let Bits = tolong(value);
    set_difference(
        iff(isnull(Bits),
            split(replace_string(tostring(value), " ", ""), ","),
            pack_array(
                iff(binary_and(Bits, 1) != 0, "internalGuest", ""),
                iff(binary_and(Bits, 2) != 0, "b2bCollaborationGuest", ""),
                iff(binary_and(Bits, 4) != 0, "b2bCollaborationMember", ""),
                iff(binary_and(Bits, 8) != 0, "b2bDirectConnectUser", ""),
                iff(binary_and(Bits, 16) != 0, "otherExternalUser", ""),
                iff(binary_and(Bits, 32) != 0, "serviceProvider", ""),
                iff(Bits >= 64, "unknownFutureValue", ""))),
        dynamic(["", "none"]))
};
AuditLogs
| where TimeGenerated >= ago(timeframe)
| where Category =~ "Policy"
| where OperationName =~ "Update conditional access policy"
| where Result =~ "success"
| mv-expand ModProp = TargetResources[0].modifiedProperties
| extend PropName = tostring(ModProp.displayName)
// Entra ID logs the whole policy, before and after, as JSON text in this one property.
| where PropName =~ "ConditionalAccessPolicy"
| extend OldValue = tostring(ModProp.oldValue)
| extend NewValue = tostring(ModProp.newValue)
| extend Old = parse_json(OldValue).conditions, New = parse_json(NewValue).conditions
| extend AddedUsers = set_difference(coalesce(New.users.excludeUsers, dynamic([])), coalesce(Old.users.excludeUsers, dynamic([])))
| extend AddedGroups = set_difference(coalesce(New.users.excludeGroups, dynamic([])), coalesce(Old.users.excludeGroups, dynamic([])))
| extend AddedRoles = set_difference(coalesce(New.users.excludeRoles, dynamic([])), coalesce(Old.users.excludeRoles, dynamic([])))
| extend AddedApplications = set_difference(coalesce(New.applications.excludeApplications, dynamic([])), coalesce(Old.applications.excludeApplications, dynamic([])))
| extend AddedLocations = set_difference(coalesce(New.locations.excludeLocations, dynamic([])), coalesce(Old.locations.excludeLocations, dynamic([])))
| extend AddedPlatforms = set_difference(coalesce(New.platforms.excludePlatforms, dynamic([])), coalesce(Old.platforms.excludePlatforms, dynamic([])))
| extend AddedServicePrincipals = set_difference(coalesce(New.clientApplications.excludeServicePrincipals, dynamic([])), coalesce(Old.clientApplications.excludeServicePrincipals, dynamic([])))
| extend AddedGuestTypes = set_difference(
      GuestTypes(New.users.excludeGuestsOrExternalUsers.guestOrExternalUserTypes),
      GuestTypes(Old.users.excludeGuestsOrExternalUsers.guestOrExternalUserTypes))
| where array_length(array_concat(AddedUsers, AddedGroups, AddedRoles, AddedApplications, AddedLocations, AddedPlatforms, AddedServicePrincipals, AddedGuestTypes)) > 0
| extend PolicyName = tostring(TargetResources[0].displayName)
| extend PolicyId   = tostring(TargetResources[0].id)
| extend ActorUpn = tostring(InitiatedBy.user.userPrincipalName)
| extend ActorApp = tostring(InitiatedBy.app.displayName)
| extend Actor    = iff(isnotempty(ActorUpn), ActorUpn, ActorApp)
| extend ActorIp  = iff(
      isnotempty(tostring(InitiatedBy.user.ipAddress)),
      tostring(InitiatedBy.user.ipAddress),
      tostring(InitiatedBy.app.ipAddress))
| extend AccountName      = iff(ActorUpn has "@", tostring(split(ActorUpn, "@")[0]), Actor)
| extend AccountUPNSuffix = iff(ActorUpn has "@", tostring(split(ActorUpn, "@")[1]), "")
| project
    TimeGenerated,
    PolicyName,
    PolicyId,
    AddedUsers,
    AddedGroups,
    AddedRoles,
    AddedApplications,
    AddedLocations,
    AddedPlatforms,
    AddedServicePrincipals,
    AddedGuestTypes,
    PropName,
    OldValue,
    NewValue,
    Actor,
    AccountName,
    AccountUPNSuffix,
    ActorIp,
    CorrelationId
| sort by TimeGenerated desc
```

### SIGMA

```yaml
title: Entra ID Conditional Access Policy Exclusion Added
id: 6b9a4e2a-1b3f-4c8e-9d0e-2f7c5a8b3e11
status: test
tags:
    - attack.defense-evasion
    - attack.t1556.009
logsource:
    product: azure
    service: auditlogs
detection:
    selection:
        Category: Policy
        OperationName: 'Update conditional access policy'
    condition: selection
level: low
```

The SIGMA rule only lists policy updates, because it cannot compare the old and new lists. Use the KQL query to see what was excluded.

**Contributed**: [Azure-Sentinel#14789](https://github.com/Azure/Azure-Sentinel/pull/14789). The first version looked for the word `exclude`, which does not match `excludeUsers`, so it missed the changes it was written for. Fix in review: [Azure-Sentinel#16160](https://github.com/Azure/Azure-Sentinel/pull/16160).

**Tested**: in a local Kusto emulator with public sample events and variations of them, not with a change from a real tenant.

## False Positives

- Legitimate policy tuning that narrows scope for a documented, valid reason
- Break-glass account exclusions added and recorded in change management
- Scheduled policy reviews that adjust exclusion lists as roles change

**Analyst note**: The signal is highest when the excluded identity is privileged, recently created, or not a known break-glass account. Every result must be validated against change records before escalating; this is intentionally a high-recall, analyst-reviewed query rather than a fire-and-forget alert.

## Investigation Steps

1. Identify the policy, the exact property changed, and the old vs. new value
2. Identify the excluded identity and check whether it is privileged, recently created, or a known break-glass account
3. Check for a corresponding change record or ticket
4. If unauthorized: remove the exclusion, review the actor's other recent Conditional Access changes, and audit sign-ins from the excluded identity during the exclusion window

## References

- [Microsoft: Conditional Access overview](https://learn.microsoft.com/entra/identity/conditional-access/overview)
- [Microsoft: Audit activity reference](https://learn.microsoft.com/entra/identity/monitoring-health/reference-audit-activities)
- [MITRE T1556.009](https://attack.mitre.org/techniques/T1556/009/)
