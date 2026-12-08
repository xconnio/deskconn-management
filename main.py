from xconn import App
from xconn.app import ExecutionMode

from deskconn.api.auth import component as auth_component
from deskconn.api.user import component as user_component
from deskconn.api.device import component as device_component
from deskconn.api.desktop import component as desktop_component
from deskconn.api.principal import component as principal_component
from deskconn.api.email import component as email_component
from deskconn.share.api import component as share_component


app = App()
app.set_execution_mode(ExecutionMode.ASYNC)


app.include_component(user_component)
app.include_component(auth_component)
app.include_component(device_component)
app.include_component(desktop_component)
app.include_component(principal_component)
app.include_component(email_component)
app.include_component(share_component)
app.set_schema_procedure("com.deskconn.account.schema.get")


def run():
    import os

    from dotenv import load_dotenv
    from xconn import connect
    from xconn._client.types import ClientConfig

    load_dotenv()
    connect(
        "main:app",
        ClientConfig(
            url=os.environ["ROUTER_URL"],
            realm="com.deskconn",
            authid=os.environ["DESKCONN_ACCOUNT_AUTHID"],
            authmethod="cryptosign",
            private_key=os.environ["DESKCONN_ACCOUNT_PRIVATE_KEY"],
        ),
    )


if __name__ == "__main__":
    run()
