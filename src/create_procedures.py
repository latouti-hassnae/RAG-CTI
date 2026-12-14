import os

DOSSIER = os.path.join("data", "raw", "procedures")
os.makedirs(DOSSIER, exist_ok=True)

ENTETE = """ID: {id}
Title: {titre}
Related: {related}
Date: 2026-11-18
Version: 1.0
Status: current
Trust: trusted (written for this project from public vendor guidance)

"""

PROCEDURES = [
    ("PROC-001", "log4shell",
     "Remediation of Log4Shell (CVE-2021-44228)",
     "CVE-2021-44228; CVE-2021-45046; T1190",
     """Purpose: remove the Log4Shell remote code execution risk in Apache Log4j 2.

Steps:
1. Inventory every system and application that uses Apache Log4j 2. Check log4j-core JAR files, including those packaged inside other JARs and containers.
2. Upgrade Log4j to a fixed release. Version 2.15.0 was the first fix but it was incomplete (CVE-2021-45046), so upgrade to 2.17.1 or later.
3. If an upgrade is not immediately possible, remove the JndiLookup class from the log4j-core JAR as a temporary mitigation. Setting formatMsgNoLookups alone is not a complete fix.
4. Block outbound connections from servers to the internet where possible, to prevent callbacks to attacker-controlled servers.
5. Search application logs for the string ${jndi: to detect exploitation attempts.
6. Re-scan the environment and document which systems were fixed.
"""),
    ("PROC-002", "eternalblue",
     "Remediation of EternalBlue (CVE-2017-0144)",
     "CVE-2017-0144; T1210",
     """Purpose: remove the SMBv1 remote code execution risk on Windows systems.

Steps:
1. Apply Microsoft security update MS17-010 to all affected Windows systems.
2. Disable the SMBv1 protocol on every system where it is not required.
3. Block inbound TCP port 445 at the network perimeter.
4. Isolate systems that cannot be patched in a restricted network segment.
5. Scan the internal network to find hosts that are still vulnerable.
6. Look for signs of compromise, such as unexpected SMB traffic or newly created services.
"""),
    ("PROC-003", "phishing-response",
     "Responding to a phishing incident",
     "T1566",
     """Purpose: contain and investigate a reported phishing message.

Steps:
1. The user reports the message through the dedicated reporting channel and does not forward it to colleagues.
2. Analyze the message: sender, headers, links and attachments. Open attachments only in a sandbox.
3. Contain: delete the message from all mailboxes and block the sender domain and malicious URLs.
4. If the user entered credentials, reset the password, revoke active sessions and check the multifactor settings.
5. If an attachment was executed, isolate the host and start a malware investigation.
6. Document the incident and use it in awareness training.
"""),
    ("PROC-004", "patch-management",
     "Patch management",
     "T1190; T1210",
     """Purpose: keep systems updated in a controlled and prioritized way.

Steps:
1. Maintain an up-to-date inventory of hardware and software.
2. Prioritize patches by severity (CVSS score) and by whether the vulnerability is known to be actively exploited.
3. Test patches on a small group of systems before wide deployment.
4. Deploy critical and actively exploited fixes as fast as possible, ideally within days. Deploy other fixes in a regular monthly cycle.
5. Prepare a rollback plan for each deployment.
6. Verify that the patch is installed and record the result.
"""),
    ("PROC-005", "ransomware-response",
     "Ransomware incident response",
     "T1486",
     """Purpose: limit damage and recover after a ransomware attack.

Steps:
1. Isolate affected systems from the network immediately.
2. Preserve evidence, such as logs, ransom notes and samples of the malware.
3. Identify the scope: which systems and accounts are affected, and how the attacker entered.
4. Notify the incident response team and management. Any decision about paying a ransom belongs to management and legal advisers.
5. Remove the attacker's access, rotate all credentials, then restore systems from clean backups.
6. Report the incident where required and document lessons learned.
"""),
    ("PROC-006", "passwords-and-mfa",
     "Password and multifactor authentication policy",
     "T1110; T1078",
     """Purpose: reduce account takeover risk.

Steps:
1. Require long passwords or passphrases of at least 12 characters, and forbid password reuse.
2. Encourage the use of a password manager.
3. Enable multifactor authentication on all remote access, email and administrator accounts.
4. Prefer authenticator apps or hardware security keys over SMS codes.
5. Block passwords that appear in known breach lists.
6. Limit login attempts and lock accounts after repeated failures.
"""),
    ("PROC-007", "backup-and-restore",
     "Backup and restore procedure",
     "T1486; T1490",
     """Purpose: make sure data can be recovered after an incident.

Steps:
1. Follow the 3-2-1 rule: three copies of the data, on two different media, with one copy stored offsite.
2. Keep at least one backup offline or immutable so ransomware cannot modify it.
3. Encrypt backups and protect backup credentials separately from normal accounts.
4. Test restoring data regularly and record how long it takes.
5. Document which systems have priority during recovery.
"""),
    ("PROC-008", "network-segmentation",
     "Network segmentation",
     "T1021; T1210",
     """Purpose: limit how far an attacker can move inside the network.

Steps:
1. Separate user, server, administration, guest and industrial networks into different segments, using VLANs and firewalls.
2. Apply a default-deny rule between segments and allow only the traffic that is needed.
3. Restrict administration protocols such as SMB and RDP between segments.
4. Monitor traffic between segments and alert on unusual connections.
5. Review the firewall rules regularly and remove rules that are no longer needed.
"""),
]

for id_, slug, titre, related, corps in PROCEDURES:
    nom = f"{id_}_{slug}.txt"
    chemin = os.path.join(DOSSIER, nom)
    contenu = ENTETE.format(id=id_, titre=titre, related=related) + corps
    with open(chemin, "w", encoding="utf-8") as f:
        f.write(contenu)
    print("Créé :", chemin)

print("\nTotal :", len(PROCEDURES), "procédures")