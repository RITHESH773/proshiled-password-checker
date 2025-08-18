import re
import math
from utils.breach_check import check_pwned
from utils.suggestions import generate_strong_password

def estimate_crack_time(pwd):
    charset = 0
    if re.search(r"[a-z]", pwd): charset += 26
    if re.search(r"[A-Z]", pwd): charset += 26
    if re.search(r"\d", pwd): charset += 10
    if re.search(r"[!@#$%^&*(),.?\":{}|<>]", pwd): charset += 32
    entropy = len(pwd) * math.log2(charset)
    guesses = 2 ** entropy
    time = guesses / (1e10) # 10 billion guesses/sec
    return round(entropy, 2), round(time, 2)

def check_strength(password):
    score = 0
    feedback = []

    if len(password) >= 8: score += 1
    else: feedback.append("Use at least 8 characters.")

    if re.search(r"[A-Z]", password): score += 1
    else: feedback.append("Add uppercase letters.")

    if re.search(r"[a-z]", password): score += 1
    else: feedback.append("Add lowercase letters.")

    if re.search(r"\d", password): score += 1
    else: feedback.append("Add numbers.")

    if re.search(r"[!@#$%^&*(),.?\":{}|<>]", password): score += 1
    else: feedback.append("Add special characters.")

    if password.lower() in ["password", "123456", "admin", "qwerty"]:
        score = 0
        feedback = ["This is a common password. Do not use it."]

    return score, feedback

def export_report(pwd, score, breach, entropy, crack_time, feedback, suggestion):
    with open("reports/latest_report.txt", "w") as f:
        f.write(f"Password: {pwd}\n")
        f.write(f"Score: {score}/5\n")
        f.write(f"Breach Status: {breach}\n")
        f.write(f"Entropy: {entropy}\n")
        f.write(f"Crack Time: {crack_time} seconds\n")
        f.write("Feedback:\n")
        for fb in feedback:
            f.write(f"- {fb}\n")
        f.write(f"Suggested Strong Password: {suggestion}\n")

# Main Program
if __name__ == "__main__":
    pwd = input("🔑 Enter your password king: ")
    score, feedback = check_strength(pwd)
    breached, breach_status = check_pwned(pwd)
    entropy, crack_time = estimate_crack_time(pwd)
    suggestion = generate_strong_password()

    print(f"\nStrength Score: {score}/5")
    print("Breach Check:", breach_status)
    print(f"Entropy: {entropy} bits")
    print(f"Estimated Crack Time: {crack_time} seconds")
    print("Suggestions:")
    for f in feedback:
        print("- " + f)
    print(f"Suggested Password: {suggestion}")

    export_report(pwd, score, breach_status, entropy, crack_time, feedback, suggestion)
    print("\n📄 Report saved to: reports/latest_report.txt")




