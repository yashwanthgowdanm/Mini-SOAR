# Mini-SOAR

Reads a sign-in log, catches three kinds of account attack, and shows how much an automatic response would have stopped.

**Live demo:** https://yashwanthgowdanm.github.io/Mini-SOAR/

## What it catches

| Attack | Rule (adjustable on the site) | Simulated response |
|---|---|---|
| Password spraying | More than 10 accounts fail from one address within 10 minutes | Block the address |
| MFA fatigue | 5 refused prompts for one account within 10 minutes | Pause the account and its prompts |
| Impossible travel | Two sign-ins over 100 miles apart that need more than 500 mph | End the session and block that address for the user |

Events are handled in time order, and a response only affects what comes after it. In the example company, 17 of 82 attack events get through with responses on, against all 82 with them off. No normal events are stopped.

The example also includes innocent look-alikes: a shared office address, a VPN user, and someone who refuses two prompts by mistake.

## Use it on a log

**In the browser:** open a CSV with `time, user, ip, event`, and optionally `lat, lon, city`. It stays on your device. Common column names and wording such as `Login Failed` also work.

**On the command line:** Python 3.9 or later, nothing to install.

```bash
python mini_soar.py examples/signins.csv --trust 192.0.2.10 --trust 192.0.2.250
```

## GitHub does the rest

- `.github/workflows/tor.yml` saves the Tor Project's exit address list every day, and the site marks sign-ins that came through Tor.
- `.github/workflows/test.yml` runs the tests on every push. One checks that the Python tool and the website agree on the same log.

## What changed from the first version

- `mini_soar.py` now runs. It started with a notebook-only command that is not valid Python.
- Rules count within a time window instead of over the whole log.
- One refused prompt followed by an approval no longer locks an account.
- Responses now stop later events, so their effect can be measured. Before, they were only listed.

`Mini_SOAR.pdf` describes the original version.

All people, addresses and events are made up, and nothing is really blocked. After changing files, bump `VERSION` in `sw.js`.
