"""The list of IAM actions is complete enough to trust, and stays readable in the plugin."""

from importlib import resources

from tfpdf.rules.iam_actions import actions_by_service


def test_the_list_holds_the_services_everyone_uses() -> None:
    services = actions_by_service()
    assert len(services) > 400
    assert sum(len(names) for names in services.values()) > 20_000
    assert "GetObject" in services["s3"]
    assert "InvokeFunction" in services["lambda"]
    assert "ListObjects" not in services["s3"]


def test_each_file_stays_under_the_limit_of_the_plugin_directory() -> None:
    files = [
        file
        for file in resources.files("tfpdf.rules.iam_actions").iterdir()
        if file.name.endswith(".txt")
    ]
    assert files
    for file in files:
        assert len(file.read_bytes()) < 256 * 1024
