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
    for (username, ip), attempts in failed_by_user_ip.items()
    if attempts >= threshold
}

# Combine both detection methods

combined_alert_users = ip_alert_users & sequence_alert_users

# Generate security event correlation report

report = []

report.append("=" * 55)
report.append("SECURITY EVENT CORRELATION REPORT")
report.append("=" * 55)

report.append("\n1. IP-BASED DETECTION")
report.append("-" * 35)

for (username, ip), attempts in failed_by_user_ip.items():

    if attempts >= threshold:
        status = "POTENTIALLY SUSPICIOUS"
    else:
        status = "BELOW ALERT THRESHOLD"

    report.append(f"Employee: {username}")
    report.append(f"Source IP: {ip}")
    report.append(f"Failed attempts: {attempts}")
    report.append(f"Status: {status}")
    report.append("")

report.append("\n2. FAILED ATTEMPTS BEFORE SUCCESS")
report.append("-" * 35)

for username, sequences in failed_before_success.items():

    for number, attempts in enumerate(sequences, start=1):

        if attempts >= threshold:
            status = "POTENTIALLY SUSPICIOUS"
        else:
            status = "BELOW ALERT THRESHOLD"

        report.append(f"Employee: {username}")
        report.append(f"Sequence: {number}")
        report.append(f"Failed attempts: {attempts}")
        report.append(f"Status: {status}")
        report.append("")

report.append("\n3. CORRELATION SUMMARY")
report.append("-" * 35)

report.append(f"IP detection: {ip_alert_users}")
report.append(f"Sequence detection: {sequence_alert_users}")
report.append(f"Both methods: {combined_alert_users}")

report.append("\n" + "=" * 55)
report.append("END OF REPORT")
report.append("=" * 55)

# Convert report lines into one string
report_text = "\n".join(report) + "\n"

# Display report
print(report_text)

# Save report automatically
with open("report.txt", "w") as file:
    file.write(report_text)

print("Report saved successfully to report.txt")

