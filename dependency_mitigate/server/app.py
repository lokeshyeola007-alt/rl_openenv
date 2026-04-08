@'
from dependency_mitigate.server.app import app as dependency_app
from dependency_mitigate.server.app import main as dependency_main

app = dependency_app


def main() -> None:
    dependency_main()


if __name__ == "__main__":
    main()
'@ | Set-Content server\app.py