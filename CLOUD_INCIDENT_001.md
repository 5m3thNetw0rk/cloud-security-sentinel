☁️ Incident Report: AWS Privilege Escalation & Geo-ViolationIncident ID: CLOUD-2026-001Severity: CRITICALStatus: CONTAINED1. Executive SummaryA critical security incident was detected in the AWS production environment involving the compromise of a service account (backup-svc). The threat actor utilized this account to create a new administrative user from an unauthorized geographic location (Australia). This activity bypasses standard identity controls and suggests a high-level credential compromise.2. Detection Logic (Telemetry)The incident was identified via cloud_hunter.py analyzing CloudTrail logs. Three high-fidelity alerts were triggered:Identity Persistence: CreateUser API call initiated by backup-svc to create admin-temp.Geo-Fencing Violation: API calls originating from 1.1.1.1 (Australia), which is outside the authorized operations zone (UK/US). This was flagged by the automated get_ip_geo enrichment module.Privilege Escalation: AttachUserPolicy granting AdministratorAccess to the newly created user admin-temp, effectively giving the attacker "God Mode" over the AWS account.3. Technical Evidence (JSON Snippet){
    "eventSource": "iam.amazonaws.com",
    "eventName": "AttachUserPolicy",
    "sourceIPAddress": "1.1.1.1",
    "userIdentity": {
        "arn": "arn:aws:iam::123456789012:user/backup-svc"
    },
    "requestParameters": {
        "userName": "admin-temp",
        "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"
    }
}
4. Root Cause AnalysisThe service account backup-svc was configured with overly permissive IAM permissions (specifically iam:*), allowing it to manage other users. Its Access Keys were likely leaked via an unencrypted .env file or captured during an earlier endpoint compromise.5. Remediation & RecoveryContainment: The admin-temp user was immediately deleted and the backup-svc access keys were deactivated and rotated.Eradication: Applied an AWS Service Control Policy (SCP) to enforce a "Deny All" on IAM changes unless originating from the corporate VPN CIDR ranges.Recovery: Performed a full IAM credential report to verify no other unauthorized users or keys were created during the dwell time.6. Compliance MappingNIST CSF: Detect (DE.AE-3), Respond (RS.AN-1).MITRE ATT&CK: T1078.004 (Cloud Accounts), T1098 (Account Manipulation).SOC2: CC6.1 (Logical Access Controls).
