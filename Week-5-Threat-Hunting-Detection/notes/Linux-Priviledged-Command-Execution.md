# Linux Privileged Command Execution
## Hypothesis
Multiple unauthorized commands being executed from a possibly compromised privileged account.

## Data source
Syslog via Microsoft XDR

## Query
```
Syslog
| where TimeGenerated > ago(24h)
| where SyslogMessage !contains "/usr/sbin/waagent/Microsoft"
| where SyslogMessage !contains "/var/lib/waagent/"
| where SeverityLevel == 'notice'
| where ProcessName == "sudo"
    or SyslogMessage contains "COMMAND="
| project
    TimeGenerated,
    Computer,
    Facility,
    SeverityLevel,
    ProcessName,
    SyslogMessage
| order by TimeGenerated desc
```


```
Syslog
| where TimeGenerated > ago(24h)
| where SyslogMessage contains "COMMAND="
| where SyslogMessage !contains "/usr/sbin/waagent/Microsoft"
| where SyslogMessage !contains "/var/lib/waagent/"
| where SeverityLevel == 'notice'
| where ProcessName == "sudo"
| extend Command=extract(@"COMMAND=(.*)$", 1, SyslogMessage)
| where Command !contains "/var/lib/waagent/"
| summarize
    Executions=count(),
    FirstSeen=min(TimeGenerated),
    LastSeen=max(TimeGenerated)
    by Computer, Command
| order by Executions desc, LastSeen desc 
```

* Note: Be sure to factor in known safe processes in KQL query to prevent including known-good, safe command execution from appearing in results.

## Expected behavior
Syslog should be providing telemetry of any privileged command execution. Unauthorized privileged command execution has a severe risk of Server compromise and disruption.

## Observed behavior
Telemetry is successful. Command execution shows reconnaissance on the servers' HFW rules, along with local account snooping.

## Finding
Visible findings from Sentinel:
* Source
* Process
* Command
* Account
* Timestamp
* Reasons for Failure 


## Conclusion
The telemetry supports detection of potential unauthorized command execution.


## Recommended action
Detects selected privileged Linux commands executed through sudo.

