# Veeam setup: an application that can only look

**Not in v0.3.1,** so [build the relay yourself](start.md#newer-than-the-release) for it.

The relay asks a backup server of Veeam Backup & Replication whether it answers and what its clock says. It is made for
version 13.2. **It reads nothing about your backups:** not whether they ran, and not whether one can be restored.

**Tested with a simulated server only.** We made it from Veeam's
[public guide of the REST API](https://helpcenter.veeam.com/references/vbr/13/rest/1.3-rev3/tag/SectionOverview). Nobody
has tried the relay or the steps on this page with a real Veeam server. If something is different on yours,
[please tell us](https://github.com/besfort-ai/relay/issues).

**The relay only reads. To sign in at Veeam it sends one request, everything else are GET requests.** The sign-in gives it
a token, which ends by itself after 15 minutes. Then the relay signs in again. It keeps the token in memory only.

## 1. The application in Veeam

Veeam lets a program sign in as an "application" with an ID and a secret. You need the role Backup Administrator to make
one. We only know the way over the page of the REST API, which comes with Veeam:

1. Open `https://backup.example.lan:9419/swagger/index.html` in a browser, with the name of your backup server. Do it on the
   backup server itself if you can: you enter your own password there, and a browser doesn't know Veeam's own
   certificate. Port 9419 is right when nobody changed it. Choose the version `1.3-rev3` at the top.
2. Sign in there with your own account. Veeam's guide says how under "Evaluation with Swagger UI" and "Authorization with
   Swagger UI".
3. Run **Get All Roles** and copy the ID of the role **Backup Viewer**.
4. Run **Register Application**, with a name such as `besfort-relay` and only this role. The answer has two values:
   `clientId`, which goes into the config of the relay, and `id`, which you need in the next step.
5. Run **Set Application Secret** with this `id`, and the day on which the secret ends, for example in a year. The answer shows
   the secret once, so store it right away as in [step 3](#3-the-relay).
6. Log out on that page.

Give the relay no other role. Backup Viewer can look at jobs and backups, which is already more than the relay asks
for. With another role, somebody who steals the secret could do more than look.

## 2. The certificate

Veeam makes its own certificate when it is installed. Pin it:

```sh
besfort fingerprint https://backup.example.lan:9419
```

Compare the SHA-256 with the one your browser shows for the page from step 1, best on the backup server itself. A
thumbprint with 40 characters is another, shorter value. If the server has a certificate from your own authority, use
`ca_file` instead of `pin_sha256`.

When Veeam gets a new certificate, the relay stops and says so. Find out first whether somebody really changed it.

## 3. The relay

`besfort init` makes the config file, if there is none yet, and says where it is. Its example is a FortiGate: if you
have none, take the whole `fortigate` part out.

```json
{
  "veeam": [
    {
      "name": "backup",
      "url": "https://backup.example.lan:9419",
      "user": "the clientId from step 1",
      "credential": "dpapi:veeam-backup",
      "pin_sha256": "..."
    }
  ]
}
```

| Setting | Value |
|---|---|
| `name` | a name of your choice, in lowercase. No other device in the config may have it |
| `url` | the address of the REST API, with its port and nothing behind it |
| `user` | the `clientId` of the application |
| `credential` | where the secret of the application is kept, never the secret itself |
| `pin_sha256` or `ca_file` | which certificate is the right one |
| `timeout_seconds` | how long the relay waits for one answer. Without it: 20 |

Store the secret on the relay machine, then check:

```sh
besfort secret set dpapi:veeam-backup      # Windows
besfort secret set keychain:veeam-backup   # macOS
besfort check
```

On Linux with systemd it works as described for the [FortiGate](fortigate-setup.md#2-rest-api-admin). If your company
keeps its secrets in [OpenBao](openbao.md) or [Infisical](infisical.md), the relay can read this one from there.

The relay's computer has to reach the backup server at TCP port 9419. A rule for this one computer is enough.

## 4. What the check says

`backup: ok, Veeam backup server, its clock says ...` means that the address, the certificate, the ID and the secret are
right. It doesn't show which role the application has, because everybody may ask Veeam for its clock.

| Message | What to do |
|---|---|
| `HTTP 401` or `403: the sign-in was refused` | Compare the ID in `user`. Is the secret stored right, and hasn't it ended? Otherwise set a new one. If Veeam was just starting, they can be right. Then start the relay again if it is running |
| `HTTP 400` | The ID or the secret can be wrong, or the server is older than 13.2 |
| `HTTP 403: something refuses the request` | Veeam lets everybody read its clock, so something else refuses it. Look at what is between the relay and the server, such as a proxy |
| `HTTP 404`, `HTTP 302` or the like | Something else answers at this address. Look at the port |
| `HTTP 500` or a higher number | The server has a problem of its own. Look at Veeam's services there |
| `no longer takes the token of the sign-in` | The relay signed in again, and it didn't help. Look whether the application is still there |
| `the relay can't reach` | Look at the address, the port and the firewall in between |

**A relay that runs keeps the secret it started with.** So start it again after you stored another one. By itself, it tries a
refused sign-in only once more, after 5 minutes. That is enough when you repaired something in Veeam in between.

## 5. Ask

Connect your AI client as in the [guide for AI clients](claude-desktop.md). If the relay is connected to a Besfort
server, the client [connects to the server](https://github.com/besfort-ai/besfort/blob/main/docs/ai-clients.md) instead.
Then ask: "Does our backup server answer, and is its clock right?"

What the assistant reads goes to the company that runs its AI model, unless the model runs on your own computer.

## A new secret

A new secret ends the old one at once, and there is no time in which both work. So:

1. Run **Set Application Secret** again, as in step 1.
2. Store the new secret under the same name, and run `besfort check`.
3. Start the relay again. Until then it can't sign in.

## Good to know

- The relay sends two kinds of requests: `POST /api/oauth2/token` with the one line `grant_type=client_credentials`, and
  `GET /api/v1/serverTime`. It refuses every other one before it leaves the computer, and it follows no redirect.
- It doesn't sign out, because that would be another request that isn't GET. The token ends by itself.
- Veeam tells its version only to its administrators, so the relay can't show it. What a server older than 13.2 answers,
  nobody has tried.
- `besfort review` has no checks for Veeam.

Veeam is a trademark of Veeam Software. This project is not affiliated with or endorsed by Veeam Software.
