"""
alerts.py
---------
This file's ONLY job is to generate fake "security events" - the kind of
thing your SIEM lab captured in real auth.log lines, but made-up here so
we don't need a real VM running.

WHY A SEPARATE FILE FOR THIS?
Keeping "things that generate data" separate from "things that analyze
data" is a common pattern. It means later you can swap this fake
generator for a real one (reading an actual log file) without touching
your classifier code at all.
"""

# `random` is a built-in Python library (comes with Python, no install
# needed) for generating random numbers/choices. We use it to pick
# random usernames, IPs, etc. so each run looks a little different.
import random

# `dataclasses` is also built-in. A "dataclass" is a shortcut for
# writing a simple class that just holds a bunch of related values
# together - like a labeled bag of data. Without it, you'd have to
# write more boilerplate code to do the same thing.
from dataclasses import dataclass

# `datetime` is built-in too. We use it to timestamp each fake alert,
# same way your real auth.log had a timestamp on every line.
from datetime import datetime, timedelta


@dataclass
class Alert:
    """
    This defines the SHAPE of one alert - every alert will have exactly
    these fields. Think of it like a form with blank fields that every
    alert must fill in.

    event_type:   what kind of thing happened (e.g. "ssh_failed_login")
    source_ip:    where it came from
    username:     which account was targeted
    timestamp:    when it happened
    raw_message:  a human-readable line, like what you'd see in auth.log
    true_label:   the ANSWER KEY - what this alert actually is
                  (benign / suspicious / malicious). Real systems don't
                  have this, but WE control the fake data, so we can
                  cheat and store the right answer to check our
                  classifier's accuracy later.
    """
    event_type: str
    source_ip: str
    username: str
    timestamp: datetime
    raw_message: str
    true_label: str  # "benign", "suspicious", or "malicious"


# A few realistic-looking IPs and usernames to randomly pick from.
# In a real system these would come from an actual log file instead.
SUSPICIOUS_IPS = ["203.0.113.5", "198.51.100.7", "192.0.2.44"]
NORMAL_IPS = ["10.0.0.12", "10.0.0.15", "127.0.0.1"]
USERNAMES = ["root", "admin", "malvo", "svc_backup", "jsmith"]


def make_ssh_bruteforce_alert(base_time: datetime) -> Alert:
    """
    Simulates one line of a brute-force attack, similar to what you
    actually captured in your SIEM lab (repeated failed SSH logins from
    the same IP against the same account, seconds apart).
    """
    ip = random.choice(SUSPICIOUS_IPS)
    user = random.choice(["root", "admin"])  # attackers usually target these
    return Alert(
        event_type="ssh_failed_login",
        source_ip=ip,
        username=user,
        timestamp=base_time,
        raw_message=f"Failed password for {user} from {ip} port {random.randint(30000,60000)} ssh2",
        true_label="malicious",
    )


def make_benign_login_alert(base_time: datetime) -> Alert:
    """A normal, everyday successful login - nothing to worry about."""
    ip = random.choice(NORMAL_IPS)
    user = random.choice(USERNAMES)
    return Alert(
        event_type="ssh_successful_login",
        source_ip=ip,
        username=user,
        timestamp=base_time,
        raw_message=f"Accepted password for {user} from {ip} port {random.randint(30000,60000)} ssh2",
        true_label="benign",
    )



def make_suspicious_filename_alert(base_time: datetime) -> Alert:
    """
    Modeled on your n8n project - a file with a sketchy double
    extension, e.g. invoice.pdf.exe. Not definitely malicious, but
    worth a closer look - hence "suspicious" rather than "malicious".
    """
    fake_filenames = ["invoice.pdf.exe", "resume.docx.scr", "photo.jpg.js"]
    return Alert(
        event_type="suspicious_file_upload",
        source_ip=random.choice(NORMAL_IPS),
        username=random.choice(USERNAMES),
        timestamp=base_time,
        raw_message=f"File uploaded: {random.choice(fake_filenames)}",
        true_label="suspicious",
    )


def make_cron_noise_alert(base_time: datetime) -> Alert:
    """Routine background system noise - the kind of thing that should
    basically always be classified as benign and ignored."""
    return Alert(
        event_type="cron_job",
        source_ip="127.0.0.1",
        username="root",
        timestamp=base_time,
        raw_message="pam_unix(cron:session): session opened for user root",
        true_label="benign",
    )


def generate_alert_stream(count: int = 50) -> list[Alert]:
    """
    This is the function main.py will actually call. It builds a list
    of `count` fake alerts, mixing the different types together with
    randomly increasing timestamps, similar to a real stream of events
    arriving over time.

    WHY A FUNCTION INSTEAD OF JUST RUNNING CODE AT THE TOP OF THE FILE?
    Wrapping this in a function means other files can `import` and call
    it whenever they want, as many times as they want, instead of the
    code running automatically the moment this file is touched.
    """
    alerts = []
    current_time = datetime.now()

    # A list of the "generator functions" above, with weights - meaning
    # benign/cron events should show up more often than attacks, just
    # like in real life most log lines are boring.
    generators = (
        [make_ssh_bruteforce_alert] * 2
        + [make_benign_login_alert] * 4
        + [make_suspicious_filename_alert] * 2
        + [make_cron_noise_alert] * 6
    )

    for _ in range(count):
        # Move the clock forward a random small amount each time, so
        # timestamps look realistic instead of identical.
        current_time += timedelta(seconds=random.randint(1, 30))
        generator_function = random.choice(generators)
        alerts.append(generator_function(current_time))

    return alerts


# This block only runs if you execute THIS file directly
# (python alerts.py), not if another file imports it. It's a common
# Python pattern for quick manual testing of just this one file.
if __name__ == "__main__":
    for alert in generate_alert_stream(10):
        print(alert)
