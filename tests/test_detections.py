"""Usage: test_detections.py [name ...]. Offline checks: file structure, balanced SPL, and regexes against sample strings. Does not run Splunk."""
import glob, os, re, sys, yaml

ROOT = os.path.join(os.path.dirname(__file__), "..", "detections")
NEED = ("title", "severity", "logs", "threat", "tuning", "references", "search")
# file: (samples at least one regex must match, samples no regex may match)
CASES = {
    "nemesiis_iis_exploit_request": (
        ["/(x(a))/.../windows/winsxs/x_aspnet_webadmin_y/default.aspx?", "autohunt/1.0", "httpcontext.current.response"],
        ["/default.aspx?id=1", "Mozilla/5.0 (Windows NT 10.0)"]),
    "nemesiis_w3wp_child_process": (
        [r"c:\windows\system32\inetsrv\w3wp.exe", r"c:\windows\system32\whoami.exe", "findstr machineKey web.config"],
        [r"c:\windows\microsoft.net\framework64\v4.0.30319\vbc.exe", r"c:\windows\explorer.exe"]),
    "nemesiis_campaign_artifacts": (
        [r"C:\ProgramData\DeviceHealth_0a1b2c3d4e\project.xml", r"\Microsoft\Windows\DeviceHealth\D12", "i.jiancai008.com", "WinDefUpdBoot"],
        ["Windows Defender Update", "microsoft.com"]),
    "netscaler_samlauth_bypass": (
        ["POST /cgi/samlauth RelayState=Y3R4PWFi", "ab12f00d1@echo", "SSLVPN LOGIN : User anonymous - Client_ip", "pitboss: NSPPE-01 unexpectedly died"],
        ["GET /vpn/index.html", "SSLVPN LOGIN : User ahmed - Client_ip"]),
    "ta393_gulf_phishing_domains": (
        ["drive.idstatus.co", "https://msupdate.co/login", "idstatus.co. ", "x@uaemissions.com", "emiliamuller2025@outlook.com"],
        ["notidstatus.co", "idstatus.com", "idstatus.co.uk", "updates.online", "outlook.com"]),
    "micollab_webshell": (
        ["/home/e-smith/awc/slides/a.php", "../../awc/slides/x.pdf"],
        ["/home/e-smith/awc/slides/deck.pdf"]),
    "vcenter_vmdir_takeover": (["cn=svcmon,cn=users", "Service Monitor"], ["cn=administrator,cn=users"]),
    "drupal_jsonapi_enumeration": (["/jsonapi/user/user", "filter[mail][value]=a"], ["/node/1", "page=2"]),
    "vite_dev_server_backdoor": (["/_sw_rpc", "/root/.claude/.credentials.json", "/proc/self/environ"], ["/src/main.ts", "/_sw_rpcs"]),
    "auditteam_opsagent": ([r"C:\Windows\System32\drivers\kvcore.sys", "d19v1tntmz2i98.cloudfront.net"], ["d111111abcdef8.cloudfront.net"]),
    "glpi_genericobject_rce_chain": (
        ["/front/pluginimage.send.php", "name=.htaccess&clean=1", "/plugins/genericobject/front/type.form.php"], ["/front/ticket.form.php", "id=4"]),
    "movabletype_rce_activity": (["/cgi-bin/mt/mt-wizard.cgi", "/cgi-bin/mt/mt.cgi", "/cgi-bin/mt/mt-data-api.cgi"], ["/cgi-bin/format.cgi"]),
    "trojan_ai_coding_login_theft": (["C:\\\\x\\\\WindowsHostService.exe", "Windows Update Health Handler"], ["Windows Update"]),
    "papercut_rce_chain": (
        ['created a new scan action: "Scan to Archive"', 'server "pcsite" (pcsite.local)', "dst=89.124.117.240 "],
        ['created a new scan action: "Scan to Email"', "189.124.117.240", "89.124.117.24"]),
    "ethersnake_iis_backdoor": (
        ["MicrosoftEdgeUpdateTask1a2F", "proxy2.plexmex1bcd.tech", "echo NEMESIIS-END"],
        ["MicrosoftEdgeUpdateTaskMachineCore", "145.86.68.64"]),
    "trellix_hx_console_access": (["/femex/x"], ["/hx/api/v3/hosts"]),
    "ui_tars_mcp_command_execution": (
        ["node mcp-server-commands --port 8089", "/usr/bin/bash", "c:\\\\windows\\\\system32\\\\cmd.exe", "/mcp"], ["/mcpherson", "/usr/bin/node"]),
    "halo2shell_halopsa_rce": (
        ["/api/tickets", "Mozilla/5.0 (halo-fp)", "numa spoof probe", "src=69.8.133.250 ", "c:\\\\halo\\\\wkhtmltoimage.exe"],
        ["/api/tickets/123", "169.8.133.250", "/api/agent"]),
    "rpg_stealer_macos": (
        ["security dump-keychain -d login.keychain-db", "com.apple.systemservices.launcher"],
        ["com.apple.systemuiserver", "security find-certificate"]),
    "eclipse_ransomware_affiliate": (
        ["dst=46.165.212.179 ", "aws s3 sync D:/data s3://x --endpoint-url https://s3.wasabisys.com", "cmd.exe /c C:/ProgramData/b8f3a1c2/pn.cmd"],
        ["146.165.212.179", "aws s3 sync . s3://mybucket", "aws s3 ls --endpoint-url https://s3.wasabisys.com"]),
    "foxit_entra_secret_abuse": (['"ipAddress":"149.88.98.71"', "python-requests/2.34.2"], ["149.88.98.7", "python-requests/2.28.1"]),
    "fake_adobe_installer_rat": (
        ["AdobeUpdatePulse", "C:\\\\Users\\\\a\\\\AppData\\\\Local\\\\Adobe\\\\DesktopService\\\\x".replace("\\\\", chr(92)), "a.cyprius.co", "cyuop.com"],
        ["Adobe Acrobat Update Task", "cyprius.co.uk", "cyuop.community"]),
    "omplocker_ai_ransomware": (["/srv/data/OMP-README.txt", "useradd -m omp-svc"], ["README.txt", "libomp-dev installed"]),
    "dataleaks2027_renamed_rclone": ([r"c:\tools\rclone.exe", "2027-dataleaks.at"], [r"c:\temp\svc.exe"]),
}

def regexes(spl):
    # SPL strings use \\ for a literal backslash before PCRE sees the pattern
    for m in re.finditer(r'match\(\w+,\s*"((?:[^"\\]|\\.)*)"\)|rex field=\w+ (?:max_match=\d+ )?"((?:[^"\\]|\\.)*)"', spl):
        p = m.group(1) if m.group(1) is not None else m.group(2)
        yield re.compile(p.replace('\\\\', '\\').replace('\\"', '"').replace("(?<indicator>", "(?P<indicator>"))

seen = set()
for path in sorted(glob.glob(os.path.join(ROOT, "*.yml"))):
    name = os.path.basename(path)[:-4]; seen.add(name)
    if sys.argv[1:] and name not in sys.argv[1:]: continue
    d = yaml.safe_load(open(path, encoding="utf-8"))
    assert all(d.get(k) for k in NEED), f"{name}: missing field"
    spl = d["search"]
    bare = re.sub(r'"(?:[^"\\]|\\.)*"', '""', spl)
    assert bare.count("(") == bare.count(")") and '"' not in bare.replace('""', ''), f"{name}: unbalanced"
    rs = list(regexes(spl))
    hit, miss = CASES.get(name, ([], []))
    for s in hit: assert any(r.search(s) for r in rs), f"{name}: should match {s!r}"
    for s in miss: assert not any(r.search(s) for r in rs), f"{name}: should not match {s!r}"
    print(f"ok {name}: {len(rs)} regexes, {len(hit)} hits, {len(miss)} misses")
assert set(CASES) <= seen
