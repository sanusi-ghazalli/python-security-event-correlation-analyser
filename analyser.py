
# Security Event Correlation Analyser
# Project 003

# Sample security events

events = [
    {"ip": "192.168.1.20", "user": "employee01", "event": "FAILED_LOGIN", "time": "10:01"},
    {"ip": "192.168.1.20", "user": "employee01", "event": "FAILED_LOGIN", "time": "10:02"},
    {"ip": "192.168.1.20", "user": "employee01", "event": "FAILED_LOGIN", "time": "10:03"},
    {"ip": "192.168.1.20", "user": "employee01", "event": "FAILED_LOGIN", "time": "10:04"},
    {"ip": "192.168.1.20", "user": "employee01", "event": "FAILED_LOGIN", "time": "10:05"},
    {"ip": "192.168.1.30", "user": "employee01", "event": "FAILED_LOGIN", "time": "10:06"},
    {"ip": "192.168.1.30", "user": "employee01", "event": "SUCCESS_LOGIN", "time": "10:07"},
    {"ip": "192.168.1.40", "user": "employee02", "event": "FAILED_LOGIN", "time": "10:02"},
    {"ip": "192.168.1.40", "user": "employee02", "event": "SUCCESS_LOGIN", "time": "10:04"},
    {"ip": "192.168.1.40", "user": "employee02", "event": "FAILED_LOGIN", "time": "10:08"}
]

# Sort security events by time

events_sorted = sorted(events, key=lambda event: event["time"])

# Sort security events by time

events_sorted = sorted(events, key=lambda event: event["time"])

# Sample security events

events = [
    {"ip": "192.168.1.20", "user": "employee01", "event": "FAILED_LOGIN", "time": "10:01"},
    {"ip": "192.168.1.20", "user": "employee01", "event": "FAILED_LOGIN", "time": "10:02"},
    {"ip": "192.168.1.20", "user": "employee01", "event": "FAILED_LOGIN", "time": "10:03"},
    {"ip": "192.168.1.20", "user": "employee01", "event": "FAILED_LOGIN", "time": "10:04"},
    {"ip": "192.168.1.20", "user": "employee01", "event": "FAILED_LOGIN", "time": "10:05"},
    {"ip": "192.168.1.30", "user": "employee01", "event": "FAILED_LOGIN", "time": "10:06"},
    {"ip": "192.168.1.30", "user": "employee01", "event": "SUCCESS_LOGIN", "time": "10:07"},
    {"ip": "192.168.1.40", "user": "employee02", "event": "FAILED_LOGIN", "time": "10:02"},
    {"ip": "192.168.1.40", "user": "employee02", "event": "SUCCESS_LOGIN", "time": "10:04"},
    {"ip": "192.168.1.40", "user": "employee02", "event": "FAILED_LOGIN", "time": "10:08"}
]

# Sort security events by time

events_sorted = sorted(events, key=lambda event: event["time"])

# Count failed login attempts by user and IP address

failed_by_user_ip = {}

for event in events_sorted:
    username = event["user"]
    ip = event["ip"]

    if event["event"] == "FAILED_LOGIN":
        key = (username, ip)

        if key not in failed_by_user_ip:
            failed_by_user_ip[key] = 0

        failed_by_user_ip[key] += 1

# Count failed login attempts by user and IP address

failed_by_user_ip = {}

for event in events_sorted:
    username = event["user"]
    ip = event["ip"]

    if event["event"] == "FAILED_LOGIN":
        key = (username, ip)

        if key not in failed_by_user_ip:
            failed_by_user_ip[key] = 0

        failed_by_user_ip[key] += 1

# Detection threshold

threshold = 3

# Identify suspicious user-IP combinations

suspicious_user_ips = []

for key, attempts in failed_by_user_ip.items():
    if attempts >= threshold:
        suspicious_user_ips.append((key, attempts))

# Count failed login attempts before each successful login

failed_attempts = {}
failed_before_success = {}

for event in events_sorted:
    username = event["user"]

    if username not in failed_attempts:
        failed_attempts[username] = 0

    if event["event"] == "FAILED_LOGIN":
        failed_attempts[username] += 1

    elif event["event"] == "SUCCESS_LOGIN":
        if username not in failed_before_success:
            failed_before_success[username] = []

        failed_before_success[username].append(
            failed_attempts[username]
        )

        failed_attempts[username] = 0

# Identify suspicious login sequences

sequence_alert_users = set()

for username, sequences in failed_before_success.items():
    for attempts in sequences:
        if attempts >= threshold:
            sequence_alert_users.add(username)

# Correlate both detection methods

ip_alert_users = {
    username
    for username, attempts in failed_by_user_ip.items()
    if attempts >= threshold
}

combined_alert_users = ip_alert_users & sequence_alert_users

# Correct IP alert users to contain usernames only

ip_alert_users = {
    username
    for (username, ip), attempts in failed_by_user_ip.items()
    if attempts >= threshold
}

# Combine both detection methods

combined_alert_users = ip_alert_users & sequence_alert_users

# Generate security event correlation report

print("=" * 55)
print("SECURITY EVENT CORRELATION REPORT")
print("=" * 55)

print("\n1. IP-BASED DETECTION")
print("-" * 35)

for (username, ip), attempts in failed_by_user_ip.items():

    if attempts >= threshold:
        status = "POTENTIALLY SUSPICIOUS"
    else:
        status = "BELOW ALERT THRESHOLD"

    print("Employee:", username)
    print("Source IP:", ip)
    print("Failed attempts:", attempts)
    print("Status:", status)
    print()

print("\n2. FAILED ATTEMPTS BEFORE SUCCESS")
print("-" * 35)

for username, sequences in failed_before_success.items():

    for number, attempts in enumerate(sequences, start=1):

        if attempts >= threshold:
            status = "POTENTIALLY SUSPICIOUS"
        else:
            status = "BELOW ALERT THRESHOLD"

        print("Employee:", username)
        print("Sequence:", number)
        print("Failed attempts:", attempts)
        print("Status:", status)
        print()

print("\n3. CORRELATION SUMMARY")
print("-" * 35)

print("IP detection:", ip_alert_users)
print("Sequence detection:", sequence_alert_users)
print("Both methods:", combined_alert_users)

print("\n" + "=" * 55)
print("END OF REPORT")
print("=" * 55)
