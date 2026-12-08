import asyncio

from xconn import Component
from xconn.exception import ApplicationError

from deskconn import helpers

# The router's account service (xconn-iam), which asks for its codes and invites to be emailed.
IAM_AUTHROLE = "xconn.iam"
CODE_PURPOSES = ("verify", "login", "password_reset")
EMAIL_NOT_SENT = "com.deskconn.error.email_not_sent"

component = Component()


@component.register("com.deskconn.email.send", allowed_roles=[IAM_AUTHROLE])
async def send(to: str, code: str | None, purpose: str, inviter: str = "", resource: str = "", role: str = ""):
    if purpose == "invite":
        sending = asyncio.to_thread(helpers.send_desktop_invite_email, inviter, to, resource, role)
    elif purpose in CODE_PURPOSES and code:
        sending = asyncio.to_thread(helpers.send_user_verification_email, to, code)
    else:
        raise ApplicationError("wamp.error.invalid_argument", f"No email for purpose '{purpose}' without a code")
    # Failing it tells the router the code never arrived.
    try:
        await sending
    except Exception as error:
        raise ApplicationError(EMAIL_NOT_SENT, f"Couldn't send the email: {error}") from error
