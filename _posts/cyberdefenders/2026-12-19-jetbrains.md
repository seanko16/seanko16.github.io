---
title: "JetBrains"
date: 2026-12-19 12:00:00 +0200
categories: [Writeups, CyberDefenders]
tags: [network-forensics, wireshark, teamcity, cve-2024-27198, authentication-bypass, webshell, docker]
description: Following an attacker through a packet capture, from an authentication bypass in JetBrains TeamCity to a new admin account, a JSP web shell, tampered credentials and a Docker escape to the host.
image:
  path: /assets/img/jetbrains/04-server-info-admin-account.png
  alt: The TeamCity version and the admin account the attacker created
---

In this CyberDefenders lab, an attacker exploited a vulnerability in a company's web server, uploaded a web shell and took full control of the system. From there, they used the server to tamper with stored credentials and reach the underlying host. The evidence was a single packet capture, so the investigation is all in Wireshark. Because the lab mentions a web shell, I focused on HTTP traffic and POST requests. All timestamps are in UTC.

## Summary

### Hosts

| IP            | Description                                          |
| ------------- | ---------------------------------------------------- |
| 23.158.56.196 | Attacker                                             |
| 172.31.25.119 | Web server running JetBrains TeamCity on port 8111   |
| 172.17.0.2    | The TeamCity Docker container on the same server     |

### Attacker artifacts

| Item              | Value                                                 |
| ----------------- | ----------------------------------------------------- |
| Vulnerability     | CVE-2024-27198, TeamCity 2023.11.3 (build 147512)     |
| Admin account     | `c91oyemw` / `CL5vzdwLuK` (role `SYSTEM_ADMIN`)       |
| Malicious plugin  | `NSt8bHTg.zip`                                        |
| Web shell         | `/plugins/NSt8bHTg/NSt8bHTg.jsp`                      |
| Tampered file     | `/tmp/Creds.txt`                                      |

### Timeline

| Time (2024-06-30) | Event                                                            |
| ----------------- | ---------------------------------------------------------------- |
| 08:01:34          | Failed login attempts to `/loginSubmit.html`                     |
| 08:02:49          | Authentication bypass: `GET /hax?jsp=/app/rest/server;.jsp`      |
| 08:02:49          | Admin account `c91oyemw` created through the REST API            |
| 08:03:06          | Malicious plugin `NSt8bHTg.zip` uploaded                         |
| 08:03:57          | First command through the web shell: `ls`                        |
| 08:13:56          | False credentials written to `/tmp/Creds.txt`                    |
| 08:19:14          | Docker commands run through the web shell                        |

## 1. Finding the attacker

I started with Wireshark's conversation statistics (Statistics > Conversations > IPv4) to see which external addresses talked to the web server, and for how long.

![IPv4 conversations in Wireshark](/assets/img/jetbrains/01-conversations.png)

The table narrowed it down to a few external addresses, and 23.158.56.196 stood out:

- It had a long session with the web server (172.31.25.119), about 1,662 seconds (28 minutes).
- It sent more data to the server than it received (162 kB out, 103 kB back), which fits uploads and commands more than browsing.
- Its HTTP traffic contained failed logins, then requests that no normal user would send (section 3). This is what confirmed it.

> **Why does every request appear twice?**  
> The capture was taken on all of the server's interfaces. Each request arrives at the server's own address (172.31.25.119) and is then forwarded to the TeamCity Docker container (172.17.0.2), so Wireshark shows both copies.
{: .prompt-info }

To look only at the attacker's web traffic, I used this filter:

```
ip.addr == 23.158.56.196 and http
```

### Key findings

- Attacker's IP address: 23.158.56.196

## 2. Failed logins

The attacker first tried to log in to `/loginSubmit.html` as `admin`:

![Login attempt as admin](/assets/img/jetbrains/02-failed-login.png)

None of the attempts worked. Every response to them is the same length (77 bytes), which is what a failed login returns.

## 3. The authentication bypass (CVE-2024-27198)

Right after the failed logins, the attacker sent a request that doesn't look like normal browsing:

![The bypass requests in Wireshark](/assets/img/jetbrains/03-bypass-requests.png)

```http
GET /hax?jsp=/app/rest/server;.jsp HTTP/1.1
```

`/app/rest/server` is a protected TeamCity REST API endpoint that returns information about the server. The attacker reached it without valid credentials, and the server answered `200 OK`. This was probably a check that the server was vulnerable before going further.

> **How the bypass works**  
> `/hax` does not exist, so TeamCity serves its error page. The error page loads whatever path is in the `jsp` parameter. TeamCity skips authentication for paths that end in `.jsp`, and the `;.jsp` at the end makes the protected API path look like one. TeamCity then returns the protected endpoint to an unauthenticated user.
{: .prompt-info }

### Identifying the version

Following the TCP stream shows the server's response, including its version:

![The server version in the response, and the account the attacker created](/assets/img/jetbrains/04-server-info-admin-account.png)

```xml
<server version="2023.11.3 (build 147512)" ...>
```

Searching for this version leads to [Rapid7's write-up](https://www.rapid7.com/blog/post/2024/03/04/etr-cve-2024-27198-and-cve-2024-27199-jetbrains-teamcity-multiple-authentication-bypass-vulnerabilities-fixed/) on two authentication bypass vulnerabilities in TeamCity, CVE-2024-27198 and CVE-2024-27199. All versions up to 2023.11.3 are affected.

![Searching for the TeamCity version](/assets/img/jetbrains/05-version-search.png)

The request in the capture matches CVE-2024-27198. It lets an unauthenticated attacker reach protected REST API endpoints and take administrative control of the server.

### Key findings

- Web server version: TeamCity 2023.11.3 (build 147512)
- Vulnerability exploited: CVE-2024-27198

## 4. Creating an admin account

The next request used the same bypass on the `users` endpoint:

```http
POST /hax?jsp=/app/rest/users;.jsp HTTP/1.1
```

Its body creates a new user with the `SYSTEM_ADMIN` role, which is full administrative control of TeamCity:

```json
{"username": "c91oyemw", "password": "CL5vzdwLuK", "email": "c91oyemw@example.com", "roles": {"role": [{"roleId": "SYSTEM_ADMIN", "scope": "g"}]}}
```

The server created the account as user `id:2`. Right after, the attacker created an access token for it (`POST /hax?jsp=/app/rest/users/id:2/tokens/...`) and authenticated to TeamCity with the new credentials over HTTP Basic Authentication. From this point the attacker didn't need the bypass any more. Every later request carries a valid `Authorization: Bearer` token.

### Key findings

- Credentials the attacker used to authenticate: `c91oyemw:CL5vzdwLuK`

## 5. Uploading the web shell

To see what the attacker did with the admin account, I filtered for their POST requests:

```
ip.addr == 23.158.56.196 and http.request.method == "POST"
```

![POST requests from the attacker](/assets/img/jetbrains/06-post-requests.png)

The attacker used TeamCity's plugin upload page, `/admin/pluginUpload.html`, to upload `NSt8bHTg.zip`. Following the stream shows that the plugin contains a JSP file, `NSt8bHTg.jsp`, which reads a `cmd` parameter and runs it with `/bin/bash -c` (or `cmd /C` on Windows), which makes it a web shell. The interpreter names are written as byte arrays in the code so they are harder to spot:

![The plugin upload and the web shell code](/assets/img/jetbrains/07-plugin-upload.png)

The attacker then enabled the plugin through `/admin/plugins.html` (`action=setEnabled`), and from then on sent commands to `/plugins/NSt8bHTg/NSt8bHTg.jsp`.

### Key findings

- Web shell uploaded by the attacker: `NSt8bHTg.zip`

## 6. Running commands through the web shell

Each command is a POST request to the web shell with the command in the `cmd` form field. The first one was `ls`, followed by `whoami`:

![The first commands in the TCP stream](/assets/img/jetbrains/08-first-command-stream.png)

The frame details give the time of the first command, 2024-06-30 08:03:57:

![Arrival time of the first command](/assets/img/jetbrains/09-first-command-time.png)

### Key findings

- First command through the web shell: `ls`, at 2024-06-30 08:03:57 UTC

## 7. Tampering with Creds.txt

The lab mentions a text file that held the web server's admin credentials. Searching the packet details of the attacker's POST requests for the string `Creds.txt` (Edit > Find Packet) found this command:

![The command that overwrote Creds.txt](/assets/img/jetbrains/10-creds-txt.png)

```bash
bash -c 'echo "username:a1l4m,password:youarecompromised" > /tmp/Creds.txt'
```

The `>` overwrote the file, so the real admin credentials were replaced with false ones. In MITRE ATT&CK this is [T1565.001, Data Manipulation: Stored Data Manipulation](https://attack.mitre.org/techniques/T1565/001/).

### Key findings

- Credentials the attacker wrote to the file: `a1l4m:youarecompromised`
- MITRE ATT&CK sub-technique: T1565.001

## 8. Escaping to the host with Docker

TeamCity was running inside a Docker container, but the attacker could still run `docker` commands from the web shell. In the same stream there is `docker run --rm -it --privileged ubuntu` at 08:19:14:

![A docker command sent to the web shell](/assets/img/jetbrains/11-docker-privileged.png)

The command that gave the attacker full access to the host was:

```bash
docker run --rm -it -v /:/host ubuntu chroot /host
```

It starts a new container with the host's entire file system mounted at `/host`, then uses `chroot` to make that the root directory. Commands from that point run against the host's own file system as root, outside the TeamCity container.

> Being able to run `docker` commands is equivalent to root on the host. A CI server that can reach the Docker daemon gives anyone who compromises it the whole machine.
{: .prompt-warning }

### Key findings

- Command that mounted the host file system: `docker run --rm -it -v /:/host ubuntu chroot /host`

## 9. MITRE ATT&CK mapping

| Tactic               | Technique                               | Evidence                |
| -------------------- | --------------------------------------- | ----------------------- |
| Initial Access       | T1190 Exploit Public-Facing Application | CVE-2024-27198          |
| Persistence          | T1136 Create Account                    | `c91oyemw`              |
| Persistence          | T1505.003 Web Shell                     | `NSt8bHTg.jsp`          |
| Execution            | T1059.004 Unix Shell                    | `cmd` parameter         |
| Impact               | T1565.001 Stored Data Manipulation      | `Creds.txt`             |
| Privilege Escalation | T1611 Escape to Host                    | `docker run -v /:/host` |

## 10. Remediation

### Containment

- Take the TeamCity server off the internet and block 23.158.56.196.
- Treat the whole host as compromised, not only the container. The attacker had root on the host through Docker.

### Eradication and recovery

- Delete the `c91oyemw` account and revoke every access token on the server, including the one the attacker created.
- Remove the `NSt8bHTg` plugin and check the plugins folder for any other unknown files.
- Review recent changes to users, projects, build configurations and plugins. Anything the attacker changed in a build can end up in the software the server builds.
- Rotate every secret TeamCity had access to: VCS tokens, deployment keys, cloud credentials and build parameters.
- Restore `Creds.txt` from a known good source, change the admin password it held, and stop storing credentials in plain-text files.
- Rebuild the host from a clean image instead of trying to clean it in place.

### Hardening

- Upgrade TeamCity to 2023.11.4 or later, which fixes CVE-2024-27198 and CVE-2024-27199. If an upgrade isn't possible right away, install JetBrains' security patch plugin.
- Don't expose the TeamCity web interface to the internet. Put it behind a VPN or an IP allowlist.
- Don't give the TeamCity container access to the Docker daemon (for example, a mounted `/var/run/docker.sock`). Run builds on separate agents instead.
- Run TeamCity as an unprivileged user. In this capture the server process ran as `root`.

### Detection

These match the exact patterns from this attack, so normal TeamCity use shouldn't trigger them:

- A request with a `jsp=` parameter whose value ends in `;.jsp`, such as `?jsp=/app/rest/users;.jsp`. TeamCity never builds URLs like this itself, so a match is the exploit.
- A POST to a JSP under `/plugins/` with a `cmd=` field in the body, such as `cmd=ls` sent to `/plugins/NSt8bHTg/NSt8bHTg.jsp`.
- The TeamCity server process running `docker run` with the host's root directory mounted (`-v /:`).
