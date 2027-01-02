# gcc-threat-detections
Splunk SIEM detections (SPL) for active exploitation, AI-driven attacks and hacking campaigns, focused on Qatar and the GCC.

## How to use
1. Open a file in `detections/` and copy the `search` block into Splunk.
2. Replace `index=*` with your own index, and follow the `tuning` notes.
3. Run it over the last 30 days first, then save it as an alert (hourly is a good start).

All detections are marked `experimental`: they were written from public reports and have not been run on a live Splunk.
Replace `index=*` before scheduling anything, because searching every index is slow.

## Detections
| Detection | Threat | Severity | Logs needed |
|---|---|---|---|
| [AuditTeam ransomware - OpsAgent loader, driver and C2](detections/auditteam_opsagent.yml) | AuditTeam ransomware (new in 2026) | critical | Sysmon 1, 3, 6, 11, 22; DNS, proxy or firewall logs |
| [2027 Dataleaks - renamed Rclone and extortion domains](detections/dataleaks2027_renamed_rclone.yml) | 2027 Dataleaks extortion group (first seen 6 December 2026) | high | Sysmon 1, 22; DNS and proxy logs |
| [Drupal - JSON:API filter enumeration](detections/drupal_jsonapi_enumeration.yml) | CVE-2026-154269 | medium | Apache or Nginx access logs, or WAF/CDN logs |
| [Eclipse ransomware - affiliate tools, servers and data theft](detections/eclipse_ransomware_affiliate.yml) | Eclipse ransomware affiliate. Its leak site lists a victim in Kuwait. | critical | Sysmon 1, 3, 11, 22; Security 4688; DNS, proxy or firewall logs |
| [EtherSnake - Python backdoor on IIS servers after NemesIIS](detections/ethersnake_iis_backdoor.yml) | EtherSnake, installed through CVE-2026-142748. It can survive the NemesIIS patch. | critical | Sysmon 1, 3, 11, 22; Security 4688, 4698; DNS, proxy or firewall logs |
| [Fake Adobe installer - memory-only RAT with Ghost persistence](detections/fake_adobe_installer_rat.yml) | Fake Adobe installer campaign, October 2026 to January 2027 | high | Sysmon 1, 6, 11, 22; Security 4688, 4698; DNS and proxy logs |
| [Foxit breach - stolen Entra app secrets used to sign in](detections/foxit_entra_secret_abuse.yml) | Foxit Admin Console breach, 31 December 2026 | critical | Microsoft Entra ID service principal sign-in logs, Microsoft Graph activity logs, Azure Activity Log |
| [GLPI - htaccess removal and GenericObject code injection](detections/glpi_genericobject_rce_chain.yml) | CVE-2020-15175 chained with CVE-2026-52728 (added to CISA KEV 29 December 2026) | critical | Apache, Nginx or IIS access logs for GLPI |
| [Halo2Shell - HaloPSA ticket API exploitation](detections/halo2shell_halopsa_rce.yml) | CVE-2026-160777 (Halo2Shell, added to CISA KEV 31 December 2026) and the Numa AI attack crew | critical | IIS or proxy logs for self-hosted HaloPSA, firewall logs, and Sysmon 1 or Security 4688 |
| [Mitel MiCollab - script dropped in conferencing slides folder](detections/micollab_webshell.yml) | CVE-2026-146868, CVE-2026-146888 and six related flaws | critical | MiCollab Linux logs (auditd, web server) and reverse proxy logs |
| [Movable Type - wizard, Data API and admin endpoint abuse](detections/movabletype_rce_activity.yml) | CVE-2026-139968 and CVE-2026-125615 (added to CISA KEV 23 and 28 December 2026) | high | Web access logs, plus Sysmon 1 on Windows hosts |
| [NemesIIS - campaign files, scheduled tasks, hashes and domains](detections/nemesiis_campaign_artifacts.yml) | NemesIIS worm, loader and ransomware chain | critical | Sysmon 1, 3, 11, 22; Security 4688, 4698; DNS, proxy or firewall logs |
| [NemesIIS - exploit request in IIS logs](detections/nemesiis_iis_exploit_request.yml) | CVE-2026-142748 (NemesIIS) and CVE-2026-105519 | critical | IIS W3C logs |
| [NemesIIS - IIS worker process starts shell or discovery tools](detections/nemesiis_w3wp_child_process.yml) | CVE-2026-142748 post-exploitation | critical | Sysmon Event ID 1, or Security 4688 with command-line logging |
| [NetScaler - SAML authentication bypass activity](detections/netscaler_samlauth_bypass.yml) | CVE-2026-19490 mass exploitation of 24 December 2026 | high | NetScaler syslog and web or WAF logs in front of the gateway |
| [OMPLocker - AI-run ransomware notes and artifacts](detections/omplocker_ai_ransomware.yml) | OMPLocker ransomware, assessed by SOCRadar as run by AI agents under human direction | critical | Sysmon 1, 11; Security 4688, 4698, 4720; Linux auditd and container logs |
| [PaperCut NG/MF - exploit chain traces](detections/papercut_rce_chain.yml) | CVE-2026-94182, CVE-2026-160616, CVE-2026-160618 and CVE-2026-160619 (added to CISA KEV 30 December 2026) | critical | PaperCut server.log, firewall or proxy logs |
| [RPG Stealer - fake Chrome update on macOS](detections/rpg_stealer_macos.yml) | RPG Stealer, which takes passwords and Claude Code, Codex and GitHub Copilot logins | high | macOS endpoint logs (EDR, osquery or unified log), firewall or proxy logs |
| [SonicWall SMA1000 - management or SSH reached from outside admin networks](detections/sonicwall_sma1000_mgmt_access.yml) | CVE-2026-152654 | high | Firewall traffic logs with src_ip, dest_ip, dest_port, action |
| [TA393 - hack-for-hire phishing against Gulf organisations](detections/ta393_gulf_phishing_domains.yml) | TA393 (overlaps with Bahamut), targeting UAE and Saudi government, energy and investment bodies | high | DNS, web proxy and email gateway logs |
| [Trellix HX Console - non-agent path or management port reached from untrusted source](detections/trellix_hx_console_access.yml) | CVE-2026-13403, CVE-2026-107105 and CVE-2026-107101 (added to CISA KEV 30 December 2026) | high | Reverse proxy or web logs, and firewall logs in front of the HX Console |
| [Trojan stealing Claude Code and Cursor logins, with crypto mining](detections/trojan_ai_coding_login_theft.yml) | Windows trojan reported by China's CVERC on 28 December 2026 | high | Sysmon 1, 11, 13; Security 4688, 4698 |
| [UI-TARS MCP servers - remote command execution](detections/ui_tars_mcp_command_execution.yml) | CVE-2026-81735 in ByteDance UI-TARS MCP servers, exploited and not fixed on npm | high | Sysmon 1 (Windows or Linux) or Security 4688; web, proxy or WAF logs |
| [VMware vCenter - suspicious SSO directory account](detections/vcenter_vmdir_takeover.yml) | CVE-2026-123903 | critical | vCenter syslog including vmdird and SSO audit events |
| [Vite - exposed dev server secret theft and backdoor](detections/vite_dev_server_backdoor.yml) | CVE-2026-140097, used to steal Claude Code, Codex and Gemini CLI logins | high | Web, proxy or WAF logs in front of development servers |

## Tests
`python3 tests/test_detections.py` checks that every file is complete and that its regexes match sample attack lines and ignore normal ones. It needs PyYAML.
