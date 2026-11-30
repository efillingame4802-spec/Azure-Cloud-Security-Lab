# Windows Failed Authentication Detection
## Hypothesis
Repeated failed authentication attempts could be indication of password guessing on our Window Server

## Data source
Windows Security Event via Microsoft XDR

## Query
```
SecurityEvent
| where TimeGenerated > ago(24h)
| where EventID == '4625'
| summarize 
FailedAttempts = count(),
FirstAttempt = min(TimeGenerated),
LastAttempt = max(TimeGenerated)
by Computer, Account, IpAddress, LogonType
| sort by FailedAttempts desc
```


```
SecurityEvent
| where TimeGenerated > ago(24h)
| where EventID == 4625
| project
    TimeGenerated,
    Computer,
    Account,
    LogonType,
    FailureReason,
    SubStatus,
    Activity
| order by TimeGenerated desc
```

## Expected behavior
Unknown username login attempts fail, regardless of password. Incorrect password = unsuccessful authentication, therefore no remote access to Server. Logs should be generated from this penetration testing.

## Observed behavior
Failed login attempts did not allow the remote entity to access server. Security Event Log telemetry was successful.

## Finding
Visible findings from Sentinel:
* Source
* Account
* Timestamp
* Reasons for Failure 


## Conclusion
The telemetry supports detection of repeated authentication failures.


## Recommended action
Create an analytics rule that generates an alert when three or more failures occur for the same account or source during a defined period.


