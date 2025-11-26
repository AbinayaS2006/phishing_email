
import os
import re
import imaplib
import email
from email.header import decode_header
from twilio.rest import Client
import requests
import time
import logging

# --- 1. CONFIGURATION: READ FROM ENVIRONMENT VARIABLES ---
# This is a secure way to handle credentials, especially for cloud deployment.
# You need to set these variables on your local machine or in your cloud environment.
# For local testing, you can set them in a .env file and use `python-dotenv`.
# In production, Cloud Run handles this for you.
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass # In production, dotenv is not needed

EMAIL_ADDRESS = os.getenv("EMAIL_ADDRESS")
EMAIL_APP_PASSWORD = os.getenv("EMAIL_APP_PASSWORD")
TWILIO_ACCOUNT_SID = os.getenv("TWILIO_ACCOUNT_SID")
TWILIO_AUTH_TOKEN = os.getenv("TWILIO_AUTH_TOKEN")
TWILIO_PHONE_NUMBER = os.getenv("TWILIO_PHONE_NUMBER")
RECIPIENT_PHONE_NUMBER = os.getenv("RECIPIENT_PHONE_NUMBER")

# Log setup for clear output
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

# --- 2. CORE FUNCTIONS ---

def safe_decode_subject(msg):
    """Decodes email subject safely."""
    try:
        subject_data, encoding = decode_header(msg.get("Subject", ""))[0]
        if isinstance(subject_data, bytes):
            return subject_data.decode(encoding or 'utf-8')
        return subject_data
    except Exception:
        return msg.get("Subject", "No Subject")

def get_body_from_email(msg):
    """Extracts the email body, preferring plain text over HTML."""
    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            cdisp = str(part.get("Content-Disposition"))
            # Find the first plain text part without an attachment
            if ctype == "text/plain" and "attachment" not in cdisp:
                return part.get_payload(decode=True).decode('utf-8', errors='ignore')
    # If no plain text, get the first non-multipart part
    return msg.get_payload(decode=True).decode('utf-8', errors='ignore')

def is_phishing(subject, body):
    """
    Analyzes an email for phishing indicators using a rule-based approach.
    This replaces the fragmented `phishing_detector.py`.
    """
    subject_lower = subject.lower() if subject else ""
    body_lower = body.lower() if body else ""
    score = 0
    urls = re.findall(r'https?://[^\s<>"]+', body)

    # Rule 1: Suspicious keywords
    suspicious_keywords = ["verify your account", "urgent action required", "password reset", "unauthorized login", "click below", "security alert"]
    for keyword in suspicious_keywords:
        if keyword in subject_lower or keyword in body_lower:
            score += 10

    # Rule 2: URL analysis
    if urls:
        score += 5 # Presence of a URL
        for url in urls:
            # Check for URL shorteners
            if any(shortener in url for shortener in ["bit.ly", "goo.gl", "t.co"]):
                score += 10
            # Check for suspicious-looking domains (e.g., misspellings)
            if re.search(r'\b(paypal|amazon|google)\b', url, re.I) and 'https://' not in url:
                 score += 15

    # You can add more rules here for a more robust detector
    # Rule 3: Mismatched sender
    # if 'paypal' in subject_lower and '@paypal.com' not in sender_email:
    #     score += 20
    
    return score > 20 # Threshold for a phishing score

def send_whatsapp_alert(sender, subject, email_body_snippet):
    """
    Sends a WhatsApp alert using the Twilio API.
    This replaces the fragmented `whatsapp_alert.py`.
    """
    try:
        client = Client(TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN)
        
        message_body = (
            "⚠️ Phishing Email Detected! ⚠️\n\n"
            f"Sender: {sender}\n"
            f"Subject: {subject}\n"
            f"--- Snippet ---\n"
            f"{email_body_snippet[:150]}...\n\n"
            "DO NOT click any links or reply to this email."
        )

        message = client.messages.create(
            from_=TWILIO_PHONE_NUMBER,
            to=RECIPIENT_PHONE_NUMBER,
            body=message_body
        )

        logging.info(f"WhatsApp alert sent successfully!")
    except Exception as e:
        logging.error(f"Error sending WhatsApp alert: {e}")

def fetch_and_analyze_emails():
    """Fetches and analyzes all unseen emails in the inbox."""
    try:
        mail = imaplib.IMAP4_SSL("imap.gmail.com")
        mail.login(EMAIL_ADDRESS, EMAIL_APP_PASSWORD)
        mail.select("inbox")

        status, data = mail.search(None, '(UNSEEN)')
        email_ids = data[0].split()

        if not email_ids:
            logging.info("No new unseen emails found.")
            return

        logging.info(f"Found {len(email_ids)} new unseen emails. Analyzing...")

        for email_id in email_ids:
            _, raw_data = mail.fetch(email_id, '(RFC822)')
            msg = email.message_from_bytes(raw_data[0][1])

            sender = msg.get("From", "Unknown Sender")
            subject = safe_decode_subject(msg)
            body = get_body_from_email(msg)
            
            logging.info(f"Processing email from: {sender} | Subject: {subject}")

            if is_phishing(subject, body):
                logging.warning(f"Phishing email detected! Sending alert.")
                send_whatsapp_alert(sender, subject, body)
            else:
                logging.info("Email is legitimate. No alert needed.")

            # Mark the email as seen to avoid reprocessing
            mail.store(email_id, '+FLAGS', '\\Seen')

        mail.close()
        mail.logout()

    except Exception as e:
        logging.error(f"An error occurred while fetching emails: {e}")

# --- 3. MAIN LOOP ---
if __name__ == "__main__":
    logging.info("Starting email phishing detector...")
    while True:
        fetch_and_analyze_emails()
        logging.info("Sleeping for 60 seconds...")
        time.sleep(60)


# End of main.py