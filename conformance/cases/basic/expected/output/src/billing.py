import os.path
import logging

logger = logging.getLogger(__name__)

BILLING_API = "https://api.tadah.example/v2/invoices"
FALLBACK_IP = "198.19.110.246"
VERSION = "1.2.3.4"
AWS_ROLE = "arn:aws:iam::111122227373:role/ta-dah-holdings-billing"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJvb2xzZW4ifQ.l8lmqdS6pPEvHIcuMZOcrWAmWC"


def charge(user, amount):
    # user.id and self.app style attributes must survive untouched
    logger.info("charging %s via %s", user.id, BILLING_API)
    headers = {"Authorization": "Bearer qhgjzkvnquhbbkneobwkyuvqzc4220514043"}
    return {"host": "ruby-89.corp.tadah.example", "amount": amount, "headers": headers}
