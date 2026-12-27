# Windows Security Incident Investigation with Splunk

## Project Overview

This project simulates a Security Operations Center (SOC) investigation of suspicious activity on a Windows endpoint using Splunk Enterprise.

The objective was to analyze Windows Security event records, identify suspicious authentication patterns, investigate account creation and privilege escalation, examine process execution, and reconstruct a potential attack sequence.

Using Splunk Search Processing Language (SPL), I investigated a simulated endpoint compromise involving repeated failed login attempts, a subsequent successful remote login, creation of an unauthorized account, administrative group membership changes, suspicious command execution, and Security audit log clearing.

**Key areas investigated:**
- Authentication monitoring and failed login detection
- Successful remote authentication analysis
- Windows account creation and privilege escalation
- Process execution and command-line analysis
- Security audit log clearing
- Event correlation and incident timeline reconstruction

## Lab Environment

| Component | Configuration |
|---|---|
| Virtualization | Oracle VirtualBox 7.2.16 |
| Operating Environment | Ubuntu Linux VM |
| SIEM Platform | Splunk Enterprise 10.6.2.5 |
| Splunk Web | http://localhost:8000 |
| Index | `windows_security_lab` |
| Dataset | Custom simulated Windows Security events |

The investigation was conducted using an existing Splunk virtual machine. A separate index was created to keep this project isolated from previously collected lab data.

## Dataset Overview

A custom CSV dataset containing **26 simulated Windows Security events** was created and ingested into Splunk.

The dataset included both routine endpoint activity and suspicious activity to provide a more realistic investigation environment.

| Event ID | Description | Records |
|---|---|---:|
| 4624 | Successful logon | 9 |
| 4625 | Failed logon | 5 |
| 4672 | Special privileges assigned to a new logon | 2 |
| 4688 | Process creation | 7 |
| 4720 | User account created | 1 |
| 4732 | Member added to a security-enabled local group | 1 |
| 1102 | Security audit log cleared | 1 |
| **Total** | | **26** |

**Dataset limitation:** The records were synthetically generated and normalized into a CSV format for this lab. They were not collected from a live Windows environment or exported directly from EVTX files. The investigation therefore demonstrates analysis techniques rather than a real-world security incident.

## Investigation Methodology

### 1. Failed Authentication Analysis

**Event ID:** 4625

The investigation began by searching for failed Windows authentication attempts.

```spl
index=windows_security_lab EventID=4625
| table _time Computer TargetUserName IpAddress LogonType Status
| sort _time
```

A total of five failed authentication attempts were identified against the `jsmith` account.

The attempts originated from the same IP address:

- Target account: `jsmith`
- Source IP: `10.10.20.55`
- Logon type: 10 (RemoteInteractive)
- Failed attempts: 5

A second query grouped the failures by account and source IP.

```spl
index=windows_security_lab EventID=4625
| stats count AS Failed_Attempts values(Status) AS Failure_Codes by TargetUserName IpAddress
| sort - Failed_Attempts
```

**Finding:** Repeated remote-interactive authentication failures targeting one account from a single source were consistent with possible password-guessing activity.

### 2. Failed-to-Successful Authentication Correlation

**Event IDs:** 4624 and 4625

The next step was to determine whether the failed attempts were followed by a successful login.

```spl
index=windows_security_lab (EventID=4624 OR EventID=4625)
| where TargetUserName="jsmith"
| table _time EventID Computer TargetUserName IpAddress LogonType TargetLogonId
| sort _time
```

The results showed five failed attempts followed by a successful remote login.

Successful authentication details:

- Account: `jsmith`
- Source IP: `10.10.20.55`
- Destination: `WS-FIN-014.corp.local`
- Logon type: 10
- Logon ID: `0x7A91F2`

**Finding:** The successful login originated from the same IP address associated with the preceding failed attempts. This established a connection between the suspicious authentication activity and the subsequent endpoint activity.

### 3. Successful Remote Logon Analysis

**Event ID:** 4624

```spl
index=windows_security_lab EventID=4624
| where TargetUserName="jsmith"
| table _time Computer TargetUserName IpAddress LogonType TargetLogonId
```

The successful authentication was recorded on `WS-FIN-014.corp.local`.

**Finding:** The Logon ID `0x7A91F2` became an important correlation point for investigating subsequent activity associated with the `jsmith` session.

### 4. User Account Creation

**Event ID:** 4720

The investigation then examined whether any new user accounts had been created.

```spl
index=windows_security_lab EventID=4720
| table _time Computer SubjectUserName TargetUserName SubjectLogonId
```

The results identified a new account:

- Account created: `svc-helpdesk`
- Account creator: `jsmith`
- Endpoint: `WS-FIN-014.corp.local`
- Logon ID: `0x7A91F2`

**Finding:** The account was created under the same Logon ID associated with the suspicious remote login. This suggested that the account creation was part of the same activity sequence.

### 5. Privilege Escalation and Administrative Group Membership

**Event ID:** 4732

The next step was to investigate changes to local security group membership.

```spl
index=windows_security_lab EventID=4732
| table _time Computer SubjectUserName SubjectLogonId GroupName MemberName
```

The results showed that `jsmith` added `svc-helpdesk` to the local `Administrators` group.

- Account performing the action: `jsmith`
- Account added: `svc-helpdesk`
- Group: `Administrators`
- Logon ID: `0x7A91F2`

To correlate account creation with the group membership change:

```spl
index=windows_security_lab (EventID=4720 OR EventID=4732)
| table _time EventID Computer SubjectUserName SubjectLogonId TargetUserName GroupName MemberName
| sort 0 _time
```

**Finding:** The newly created account was subsequently added to the local Administrators group. Both events were associated with the same endpoint, initiating account, and Logon ID.

This demonstrated a clear sequence of account creation followed by administrative privilege assignment.

### 6. Process Execution Analysis

**Event ID:** 4688

Process creation events were examined to identify commands executed during the suspicious sessions.

```spl
index=windows_security_lab EventID=4688
| table _time Computer SubjectUserName SubjectLogonId NewProcessName CommandLine ParentProcessName
| sort 0 _time
```

Several notable commands were identified.

| Account | Executed Command | Significance |
|---|---|---|
| jsmith | `whoami.exe /all` | Account and privilege reconnaissance |
| jsmith | `net.exe user` | User account enumeration |
| svc-helpdesk | `cmd.exe /c net.exe localgroup Administrators svc-helpdesk /add` | Attempt to add itself to Administrators |
| svc-helpdesk | `wevtutil.exe cl Security` | Command to clear the Security event log |

The process events were correlated using usernames, timestamps, and Logon IDs.

**Finding:** The commands were consistent with reconnaissance, administrative group manipulation, and attempted removal of audit evidence.

The `net.exe localgroup` command was recorded as process execution. The earlier Event ID 4732 independently confirmed the actual group membership change; the later command should not be interpreted as a second confirmed membership change.

### 7. Security Audit Log Clearing

**Event ID:** 1102

The investigation concluded its examination of suspicious activity by searching for Windows Security audit log clearing.

```spl
index=windows_security_lab EventID=1102
| table _time Computer SubjectUserName SubjectLogonId
```

The results identified an Event ID 1102 record.

- Account: `svc-helpdesk`
- Endpoint: `WS-FIN-014.corp.local`
- Logon ID: `0x8B10C4`

The event occurred shortly after the execution of:

```text
wevtutil.exe cl Security
```

**Finding:** The process creation record and Event ID 1102 provided strong supporting evidence that the Security audit log was cleared under the `svc-helpdesk` session.

### 8. Incident Timeline Reconstruction

The final stage involved correlating the collected events into a chronological sequence.

```spl
index=windows_security_lab
| table _time EventID Computer SubjectUserName SubjectLogonId TargetUserName TargetLogonId IpAddress LogonType GroupName MemberName NewProcessName CommandLine
| sort 0 _time
```

The later events were also examined using a timestamp filter to review the final stage of the activity.

```spl
index=windows_security_lab
| where _time >= strptime("2026-12-27 08:23:00", "%Y-%m-%d %H:%M:%S")
| table _time EventID Computer SubjectUserName SubjectLogonId TargetUserName IpAddress NewProcessName CommandLine
| sort 0 _time
```

## Incident Timeline

| Time | Activity | Event ID |
|---|---|---|
| 08:14 | Five failed remote login attempts against `jsmith` | 4625 |
| 08:15 | Successful remote login by `jsmith` | 4624 |
| 08:15 | Special privileges assigned to the logon session | 4672 |
| 08:17 | `whoami.exe /all` executed | 4688 |
| 08:18 | `net.exe user` executed | 4688 |
| 08:20 | `svc-helpdesk` account created | 4720 |
| 08:22 | `svc-helpdesk` added to local Administrators group | 4732 |
| 08:23 | `svc-helpdesk` successfully logs in remotely | 4624 |
| 08:23 | Special privileges assigned to the new logon session | 4672 |
| 08:24 | Administrative group modification command executed | 4688 |
| 08:25 | Security log-clearing command executed | 4688 |
| 08:25 | Security audit log cleared | 1102 |

## Key Investigation Findings

The investigation identified a sequence of suspicious activities on `WS-FIN-014.corp.local`:

1. Multiple failed remote authentication attempts targeted the `jsmith` account from `10.10.20.55`.
2. A successful remote login followed from the same IP address.
3. The authenticated session performed account and privilege reconnaissance.
4. A new account, `svc-helpdesk`, was created.
5. The new account was added to the local Administrators group.
6. The newly created account subsequently authenticated remotely from the same source IP.
7. Administrative commands and a Security log-clearing command were executed.
8. Windows recorded the Security audit log clearing through Event ID 1102.

The relationship between the authentication events, account creation, group membership change, process execution, and logon session identifiers helped reconstruct the sequence.

## Conclusion

This project demonstrated how Splunk can be used to investigate suspicious Windows endpoint activity through Security event analysis and event correlation.

By examining authentication events, account management activity, process creation records, and audit log events, I reconstructed a simulated incident consistent with unauthorized remote access, persistence through account creation, privilege escalation, and attempted evidence destruction.

The investigation also demonstrated the importance of correlating multiple event sources rather than relying on a single suspicious event.

## Skills Demonstrated

- Splunk Enterprise and Search Processing Language (SPL)
- Windows Security Event Log Analysis
- Authentication and Failed Login Investigation
- Account Creation and Privilege Escalation Detection
- Process Execution and Command-Line Analysis
- Logon ID and Event Correlation
- Incident Timeline Reconstruction
- Security Incident Investigation and Documentation

## Evidence and Screenshots

The following screenshots document the investigation process and key findings.

### 1. Lab Setup and Data Ingestion

**Splunk index creation**

![Splunk index creation](evidence/01-windows-security-index.PNG)

**Windows Security event ingestion**

![Windows Security events ingested](evidence/02-windows-security-events-ingested.PNG)

### 2. Authentication Investigation

**Failed authentication attempts**

![Brute force detection](evidence/03-brute-force-detection.PNG)

**Failed-to-successful authentication correlation**

![Failed to successful authentication](evidence/04-failed-to-successful-authentication.PNG)

**Successful remote logon**

![Successful remote logon](evidence/05-successful-remote-logon.PNG)

### 3. Account Creation and Privilege Escalation

**Account creation event**

![Account creation](evidence/06-account-creation-event.PNG)

**Administrator group membership change**

![Administrator group addition](evidence/07-administrator-group-addition.PNG)

**Account creation and privilege escalation timeline**

![Account creation and escalation timeline](evidence/08-account-creation-and-escalation-timeline.PNG)

### 4. Process Execution and Evidence Destruction

**Suspicious process execution**

![Suspicious process execution](evidence/09-suspicious-process-execution.PNG)

**Security audit log cleared**

![Security audit log cleared](evidence/10-security-audit-log-cleared.PNG)

### 5. Complete Incident Timeline

![Complete incident timeline](evidence/11-complete-incident-timeline.PNG)

---

**Project Type:** Simulated SOC Investigation  
**Platform:** Splunk Enterprise  
**Data Source:** Custom simulated Windows Security event dataset  
**Focus:** Windows Endpoint Security Monitoring and Incident Investigation

**Download Dataset:** [windows_security_lab_dataset.csv](windows_security_lab_dataset.csv)
