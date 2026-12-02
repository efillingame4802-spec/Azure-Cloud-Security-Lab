# Unauthorized Azure Role Assignment
## Hypothesis
Unauthorized Role Assignment in Azure environment
## Data source
AzureActivity via Microsoft XDR

## Query
```
AzureActivity
| where TimeGenerated > ago(7d)
| where OperationNameValue =~ "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE"
| extend Props = parse_json(Properties)
| project
    TimeGenerated,
    Caller,
    CallerIpAddress,
    ActivityStatusValue,
    Properties,
    Results = tostring(Props.SubjectName),
    ResourceGroup,
    ResourceId,
    CorrelationId
| order by TimeGenerated desc
```


```
AzureActivity
| where TimeGenerated > ago(7d)
| where OperationNameValue contains "role"
| where ActivityStatusValue == "Succeeded"
| where OperationNameValue == @"Add eligible member to role in PIM requested (timebound)"
| extend Props = parse_json(Properties)
| project
    TimeGenerated,
    OperationNameValue,
    Caller,
    CallerIpAddress,
    ActivityStatusValue,
    SubjectName = tostring(Props.SubjectName),
    ResourceGroup,
    ResourceId
| order by TimeGenerated desc
```
## Expected behavior
Azure should be providing telemetry of any Role Assignments in the Subscription and Resource-Group level. Unauthorized role-assignments in Azure can lead to malicious activity including data exfiltration and server compromise.

## Observed behavior
Telemetry is successful. Logs show role assignment at the subscription level, along with the subject's name.

## Finding
Visible findings from Sentinel:
* CallerIpAddress
* ActivityStatusValue
* SubjectName
* ResourceGroup
* ResourceId


## Conclusion
The telemetry supports detection of potential unauthorized role assignments.


## Recommended action
Detection rule that triggers alerts when a user is assigned a permanent role in Azure.
