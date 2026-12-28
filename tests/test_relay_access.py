"""Configuration never invokes a relay command; every transport is mocked."""

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from pydantic import SecretStr

from pyakuvox.clients.local.webui import FirmwareAuthMode, HttpApiConfig, WebUIClient
from pyakuvox.config import LocalSettings
from pyakuvox.exceptions import AmbiguousMutationError, AuthenticationError, DeviceError
from pyakuvox.relay_access import configure_web_relay_access


@pytest.fixture
def setup_clients():
    settings = LocalSettings(
        host="192.0.2.5",
        port=443,
        use_ssl=True,
        verify_ssl=True,
        username="operator",
        password=SecretStr("private-test-value"),
    )
    web = AsyncMock()
    web.__aenter__.return_value = web
    cfg = HttpApiConfig(
        enabled=False,
        auth_mode=FirmwareAuthMode.NONE,
        raw_fields={k: "" for k in ("hcEnable", "hcAuthMode", "hcUserName", "hcPassword")},
    )
    web.get_http_api_config.return_value = cfg
    web.set_http_api_config.return_value = HttpApiConfig(
        enabled=True, auth_mode=FirmwareAuthMode.DIGEST
    )
    client = AsyncMock()
    client.__aenter__.return_value = client
    client.get_device_info.return_value = SimpleNamespace(identity=SimpleNamespace(model="X916"))
    client.get_relay_status.return_value = [SimpleNamespace(number=1), SimpleNamespace(number=2)]
    with (
        patch("pyakuvox.relay_access.WebUIClient", return_value=web),
        patch("pyakuvox.relay_access.LocalClient", return_value=client) as factory,
    ):
        yield settings, web, client, factory


async def test_preview_does_not_write_or_actuate(setup_clients):
    settings, web, client, _ = setup_clients
    result = await configure_web_relay_access(settings, model="X916", relay_numbers=(1,))
    assert result["verdict"] == "preview"
    web.set_http_api_config.assert_not_called()
    client.trigger_relay.assert_not_called()
    assert "private-test-value" not in json.dumps(result)


async def test_apply_config_only_and_verify_relay_inventory(setup_clients):
    settings, web, client, factory = setup_clients
    result = await configure_web_relay_access(
        settings, model="X916", relay_numbers=(1, 2), apply=True
    )
    assert result["verified"] and result["applied"]
    web.set_http_api_config.assert_awaited_once_with(
        enabled=True,
        auth_mode=FirmwareAuthMode.DIGEST,
        username="operator",
        password="private-test-value",
    )
    assert factory.call_args.kwargs["max_retries"] == 0
    client.trigger_relay.assert_not_called()
    assert "private-test-value" not in json.dumps(result)


async def test_repeat_is_noop(setup_clients):
    settings, web, client, _ = setup_clients
    web.get_http_api_config.return_value.enabled = True
    web.get_http_api_config.return_value.auth_mode = FirmwareAuthMode.DIGEST
    result = await configure_web_relay_access(
        settings, model="X916", relay_numbers=(1,), apply=True
    )
    assert result["verdict"] == "already_configured"
    web.set_http_api_config.assert_not_called()
    client.trigger_relay.assert_not_called()


@pytest.mark.parametrize("failure", ["write", "readback", "missing_relay"])
async def test_ambiguous_write_is_never_retried(setup_clients, failure):
    settings, web, client, _ = setup_clients
    if failure == "write":
        web.set_http_api_config.side_effect = TimeoutError()
    elif failure == "readback":
        client.get_device_info.side_effect = DeviceError("private-test-value")
    else:
        client.get_relay_status.return_value = []
    with pytest.raises(AmbiguousMutationError, match="read back before retrying") as exc:
        await configure_web_relay_access(settings, model="X916", relay_numbers=(1,), apply=True)
    assert "private-test-value" not in str(exc.value)
    assert web.set_http_api_config.await_count == 1
    client.trigger_relay.assert_not_called()


@pytest.mark.parametrize("change", [{"use_ssl": False}, {"verify_ssl": False}])
async def test_no_tls_downgrade(setup_clients, change):
    settings, web, _, _ = setup_clients
    with pytest.raises(ValueError, match="Verified HTTPS"):
        await configure_web_relay_access(
            settings.model_copy(update=change), model="X916", relay_numbers=(1,), apply=True
        )
    web.login.assert_not_called()


async def test_missing_fields_block_write(setup_clients):
    settings, web, _, _ = setup_clients
    web.get_http_api_config.return_value.raw_fields = {}
    with pytest.raises(DeviceError, match="no write attempted"):
        await configure_web_relay_access(settings, model="X916", relay_numbers=(1,), apply=True)
    web.set_http_api_config.assert_not_called()


@pytest.mark.parametrize("numbers", [(), (True,), (0,), (9,), (1, 1)])
async def test_invalid_relay_selection(setup_clients, numbers):
    settings, web, _, _ = setup_clients
    with pytest.raises(ValueError):
        await configure_web_relay_access(settings, model="X916", relay_numbers=numbers, apply=True)
    web.login.assert_not_called()


async def test_spa_uses_existing_api_configuration_dialect(setup_clients):
    settings, web, client, _ = setup_clients
    web.get_http_api_config.return_value.raw_fields = {
        f"Config.DoorSetting.APIFCGI.{key}": ""
        for key in ("Enable", "AuthMode", "UserName", "Password")
    }
    client.get_device_info.return_value.identity.model = "S535"
    with patch("pyakuvox.relay_access.WebApiClient", return_value=web):
        result = await configure_web_relay_access(
            settings, model="S535", relay_numbers=(1,), apply=True
        )
    assert result["verified"]
    web.set_http_api_config.assert_awaited_once()
    client.trigger_relay.assert_not_called()


async def test_unknown_model_never_logs_in(setup_clients):
    settings, web, _, _ = setup_clients
    with pytest.raises(ValueError, match="strategy"):
        await configure_web_relay_access(settings, model="UNKNOWN", relay_numbers=(1,), apply=True)
    web.login.assert_not_called()


async def test_model_mismatch_does_not_reconfigure_ready_api(setup_clients):
    settings, web, client, _ = setup_clients
    web.get_http_api_config.return_value.enabled = True
    web.get_http_api_config.return_value.auth_mode = FirmwareAuthMode.DIGEST
    client.get_device_info.return_value.identity.model = "DIFFERENT"
    with pytest.raises(DeviceError, match="model"):
        await configure_web_relay_access(settings, model="X916", relay_numbers=(1,), apply=True)
    web.set_http_api_config.assert_not_called()


def write_only_form(*, enabled=False, username="operator"):
    # Sanitized FCGI API-page layout. No password or placeholder is returned.
    return HttpApiConfig(
        enabled=enabled,
        auth_mode=FirmwareAuthMode.DIGEST if enabled else FirmwareAuthMode.WHITELIST,
        username=username,
        raw_fields={
            "hcEnable": "1" if enabled else "0",
            "hcAuthMode": "4" if enabled else "2",
            "hcUserName": username,
            "hcProductModelEx": "X916S",
            "hcDoorSettingTheme": "0",
            "hcCurUserType": "0",
            "hcResetFactoryFlag": "0",
            "hcResetPasswordFlag": "0",
            "hcSecurityQuestionIndex": "0",
            **{f"hcIP_{n:02d}": "" for n in range(1, 6)},
        },
    )


async def test_x916_write_only_preview_does_not_claim_a_blank_password(setup_clients):
    settings, web, client, _ = setup_clients
    web.get_http_api_config.return_value = write_only_form()
    preview = await configure_web_relay_access(settings, model="X916", relay_numbers=(1,))
    assert preview["before"]["password_set"] is None
    assert preview["verified"] is False and not preview["applied"]
    assert "private-test-value" not in json.dumps(preview)
    web.set_http_api_config.assert_not_called()
    client.trigger_relay.assert_not_called()


async def test_write_only_x916_proves_saved_digest_by_status(setup_clients):
    settings, web, client, factory = setup_clients
    web.get_http_api_config.return_value = write_only_form(username="")
    web.set_http_api_config.return_value = write_only_form(enabled=True)
    result = await configure_web_relay_access(
        settings, model="X916", relay_numbers=(1,), apply=True
    )
    assert result["applied"] and result["verified"]
    assert result["available_relays"] == [1, 2]
    assert result["after"]["password_set"] is None
    assert "private-test-value" not in json.dumps(result)
    web.set_http_api_config.assert_awaited_once_with(
        enabled=True,
        auth_mode=FirmwareAuthMode.DIGEST,
        username=settings.username,
        password="private-test-value",
    )
    assert factory.call_args.args[0].auth_type.value == "digest"
    client.get_device_info.assert_awaited_once()
    client.get_relay_status.assert_awaited_once()
    client.trigger_relay.assert_not_called()


async def test_write_only_existing_digest_is_verified_without_rewriting(setup_clients):
    settings, web, client, _ = setup_clients
    web.get_http_api_config.return_value = write_only_form(enabled=True)
    result = await configure_web_relay_access(
        settings, model="X916", relay_numbers=(1,), apply=True
    )
    assert result["verified"] and not result["applied"]
    web.set_http_api_config.assert_not_called()
    client.trigger_relay.assert_not_called()


@pytest.mark.parametrize(
    "key",
    ["hcEnable", "hcAuthMode", "hcUserName", "hcIP_05", "hcProductModelEx", "hcDoorSettingTheme"],
)
async def test_partial_write_only_page_still_fails_closed(setup_clients, key):
    settings, web, client, _ = setup_clients
    form = write_only_form()
    del form.raw_fields[key]
    web.get_http_api_config.return_value = form
    with pytest.raises(DeviceError, match="no write attempted"):
        await configure_web_relay_access(settings, model="X916", relay_numbers=(1,), apply=True)
    web.set_http_api_config.assert_not_called()
    client.trigger_relay.assert_not_called()


@pytest.mark.parametrize(
    "key,value",
    [
        ("hcEnable", "9"),
        ("hcAuthMode", "99"),
        ("hcProductModelEx", "X916-unknown"),
        ("hcProductModelEx", "R29C"),
        ("hcProductModelEx", ""),
    ],
)
async def test_unrecognized_write_only_page_refuses_configuration(setup_clients, key, value):
    settings, web, _, _ = setup_clients
    form = write_only_form()
    form.raw_fields[key] = value
    web.get_http_api_config.return_value = form
    with pytest.raises(DeviceError, match="no write attempted"):
        await configure_web_relay_access(settings, model="X916", relay_numbers=(1,), apply=True)
    web.set_http_api_config.assert_not_called()


@pytest.mark.parametrize("model", ["R29C", "X916-other", "S535"])
async def test_other_profiles_keep_complete_field_requirement(setup_clients, model):
    settings, web, _, _ = setup_clients
    web.get_http_api_config.return_value = write_only_form()
    with (
        patch("pyakuvox.relay_access.WebApiClient", return_value=web),
        pytest.raises(DeviceError, match="no write attempted"),
    ):
        await configure_web_relay_access(settings, model=model, relay_numbers=(1,), apply=True)
    web.set_http_api_config.assert_not_called()


@pytest.mark.parametrize("error", ["missing", "account", "identity", "digest", "relay"])
async def test_write_only_readback_failure_is_ambiguous_without_replay(setup_clients, error):
    settings, web, client, _ = setup_clients
    web.get_http_api_config.return_value = write_only_form()
    after = write_only_form(enabled=True)
    web.set_http_api_config.return_value = after
    if error == "missing":
        del after.raw_fields["hcAuthMode"]
    elif error == "account":
        after.username = "unrelated"
        after.raw_fields["hcUserName"] = after.username
    elif error == "identity":
        client.get_device_info.return_value.identity.model = "R29C"
    elif error == "digest":
        client.get_device_info.side_effect = AuthenticationError("private-test-value")
    elif error == "relay":
        client.get_relay_status.return_value = []
    with pytest.raises(AmbiguousMutationError, match="read back") as exc:
        await configure_web_relay_access(settings, model="X916", relay_numbers=(1,), apply=True)
    assert "private-test-value" not in str(exc.value)
    assert web.set_http_api_config.await_count == 1
    client.trigger_relay.assert_not_called()


async def test_write_only_does_not_take_over_another_api_account(setup_clients):
    settings, web, _, _ = setup_clients
    web.get_http_api_config.return_value = write_only_form(username="peer")
    with pytest.raises(DeviceError, match="account differs"):
        await configure_web_relay_access(settings, model="X916", relay_numbers=(1,), apply=True)
    web.set_http_api_config.assert_not_called()


async def test_write_only_real_fcgi_reader_and_submission(setup_clients):
    settings, web, client, _ = setup_clients

    panel = WebUIClient("192.0.2.5")
    panel._session_id = "mock"
    panel._get = AsyncMock()
    panel._write_page = AsyncMock(return_value=200)

    def page(config):
        return SimpleNamespace(
            text="".join(
                f"<input id={k} type=hidden value='{v}'>" for k, v in config.raw_fields.items()
            )
        )

    panel._get.side_effect = [
        page(write_only_form(username="")),
        page(write_only_form(enabled=True)),
    ]
    web.get_http_api_config.side_effect = panel.get_http_api_config
    web.set_http_api_config.side_effect = panel.set_http_api_config
    result = await configure_web_relay_access(
        settings, model="X916", relay_numbers=(1,), apply=True
    )
    assert result["verified"] and result["after"]["password_set"] is None
    panel._write_page.assert_awaited_once()
    url, body = panel._write_page.call_args.args
    assert url == "id=130&id=16"
    assert set(part.partition("=")[0] for part in body.split("&")) == {
        "begin",
        "Operation",
        "cEnable",
        "cAuthMode",
        "cUserName",
        "cPassword",
        "SubmitData",
    }
    assert "private-test-value" not in body
    client.trigger_relay.assert_not_called()
