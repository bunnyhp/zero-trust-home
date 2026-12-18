# Zero trust at home: nothing open to the internet

A few servers, a laptop, a phone. I want to open every app from anywhere. Nobody else should even see that something is there. And being in the house must not help: a guest on the Wi-Fi or a cheap light bulb is inside the house too.

The policy, the names, the addresses and the ports in this repo are made up. My own stay at home.

## The rules, and how to check each one

| Rule | How | Check |
|---|---|---|
| Nothing is open to the internet | Tailscale joins the devices directly. No port forward in the router. Its function for public pages ("Funnel") stays off | `tailscale funnel status` on every machine |
| Being in the house gives no rights | Each app listens only to its own machine (`127.0.0.1`). `tailscale serve` hands it to my devices, with a real certificate | open the same app at its home address: no answer |
| A machine reaches only what it needs | [`tailscale-policy.hujson`](tailscale-policy.hujson): in this example the web server reaches one port of the database, and a trap in the cloud reaches only the log server | `check.py` |
| A shell needs a person | No SSH keys. Tailscale asks for a fresh sign-in, at the latest after 12 hours | I meet it every day |
| An AI gets less than a person | The assistant sits in a closed network: one model, one search page. No mail, no passwords, no Docker | try it from inside its box: no way out |
| Somebody inside is noticed | A canary: a fake storage box that nobody needs | touch it and wait for the alarm |

## Try the doors, do not trust the file

A policy is a wish until somebody tries the doors. `check.py` reads the policy, takes the role of one machine, knocks on another one and compares. With the example policy it can look like this:

```
$ python3 check.py tag:web tag:db db.example.ts.net 198.51.100.10
private network: 28 doors tried, 1 open as planned, not planned: none
home network: 28 doors tried, 0 open as planned, not planned: [22, 111]
```

The second line is the reason why I wrote it. **The policy guards only the private network.** Two machines that also share a cable or a Wi-Fi can meet there, and then the policy means nothing. So the check knocks at both addresses.

What it taught me:

- A service for network drives that I do not use was answering. Switched off.
- On Windows, look at the type of the network first. A Wi-Fi that Windows calls "private" opens file sharing to everybody in the house. "Public" closes it, and Tailscale keeps working.

## What I learned

- **The rule "a shell needs a person" also counts for me at night.** A long job over SSH stopped after 12 hours, because nobody was there to sign in. Such jobs have to run on the server itself.
- **"Every server may reach every other server" is the quick way, and it is wrong.** If one app is broken open, the attacker sees all ports of the others. The example allows single ports.

## What this does not stop

- Somebody with your Tailscale account. It is the one key to everything, so give it a second factor.
- A stolen server. Servers with a tag never have to sign in again, so you must remove it by hand.
- A bad update of an app. The canary and the logs are there for that.

## Run it

```bash
python3 check.py tag:web tag:db db.example.ts.net 198.51.100.10
python3 -m unittest discover -s tests
```

Python 3.11 or newer, no packages. Only knock on machines that are yours. Put your own names and ports in the policy, paste it in the admin console, and then give your servers the tags: the tags do not exist before that.
