"""Store protocols and optional TestFlight/App Store clients backed by the C++ SDK.

Calls are synchronous; serialize operations on each client. Contexts/catalogs and
metadata use bytes, download operations return metadata dictionaries. Use
asyncio.to_thread for standalone clients in async applications.
"""
from __future__ import annotations

import base64
import ctypes as c
import getpass
import json
from pathlib import Path

from .models import HttpResponse
from .native import (AccountSession, Client, Library, StoreSession, _NativeClient,
                     _Options, _DeviceHeaders, _Request, _TwoFactor, _Download, _path, _utf8)

STORE_PROTOCOLS = ("android_music", "macos_accounts", "configurator")
SAP_PLATFORMS = {"macos": 1, "android": 66}
SAP_VERSIONS = (200, 210)


def _data(value):
    if isinstance(value, dict):
        value = json.dumps(value).encode("utf-8")
    elif isinstance(value, str):
        value = value.encode("utf-8")
    return (c.c_uint8 * len(value)).from_buffer_copy(value), len(value)


def _headers(value):
    if value is not None and (not isinstance(value, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in value.items()
    )):
        raise TypeError("headers must map strings to strings")
    return json.dumps(value or {}).encode("utf-8")


def _app_id(value):
    if isinstance(value, bool) or not isinstance(value, int) or not 0 < value < 2**64:
        raise ValueError("app_id must be a positive unsigned 64-bit integer")
    return value


class _StoreOwner(_NativeClient):
    def _set_download_transport(self, kind, transport):
        if transport is None:
            return
        def download(_context, url, path, output):
            try:
                reply = transport(url.decode("utf-8"), Path(path.decode("utf-8")))
                output.contents.status = reply.status
                output.contents.content_length = reply.content_length
                return 0
            except BaseException as error:
                self._callback_error = error
                return -1
        self._download_callback = _Download(download)
        try:
            self._check(self._library._function(
                f"aauth_{kind}_client_set_download_transport")(self._handle, self._download_callback, None))
        except BaseException:
            self.close()
            raise

    def _start(self, library=None, transport=None, clock=None):
        library = library if isinstance(library, Library) else Library(library)
        self._init_callbacks(library, transport, clock)
        self._options = _Options(*self._callbacks, None)

    def _create(self, name, *arguments):
        try:
            self._check(self._library._function(name)(*arguments, c.byref(self._handle)))
        except BaseException:
            self.close()
            raise

    def _bytes(self, name, *arguments):
        self._prepare()
        return self._library._buffer(self._library._function(name), self._handle,
                                     *arguments, check=self._check)

    def _session(self, function, *arguments):
        result = c.c_void_p()
        try:
            self._check(function(*arguments, c.byref(result)))
            return StoreSession(self._library, result)
        except BaseException:
            if result:
                self._library._native.aauth_store_session_free(result)
            raise


def _u32(value, name):
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < 2**32:
        raise ValueError(f"{name} must be an unsigned 32-bit integer")
    return value


class FairPlayAccount(_NativeClient):
    """Hardware-bound FairPlay enrollment imported from machine authorization."""
    _free_name = "aauth_fairplay_account_free"

    def __init__(self, library, handle):
        self._init_callbacks(library)
        self._handle = handle
        self._options = None

    @classmethod
    def create(cls, dsid, user, *, library=None):
        dsid = _app_id(dsid)
        user = _u32(user, "user")
        library = library if isinstance(library, Library) else Library(library)
        handle = c.c_void_p()
        try:
            library._check(library._function("aauth_fairplay_account_create")(
                dsid, user, c.byref(handle)))
            return cls(library, handle)
        except BaseException:
            if handle:
                library._native.aauth_fairplay_account_free(handle)
            raise

    @classmethod
    def from_keybag(cls, dsid, keybag, logical52, hardware6, *, library=None):
        if isinstance(dsid, bool) or not isinstance(dsid, int) or not 0 < dsid < 2**64:
            raise ValueError("dsid must be a positive unsigned 64-bit integer")
        library = library if isinstance(library, Library) else Library(library)
        bag, bag_size = _data(keybag)
        logical, logical_size = _data(logical52)
        hardware, hardware_size = _data(hardware6)
        handle = c.c_void_p()
        try:
            library._check(library._function("aauth_fairplay_account_from_keybag")(
                dsid, bag, bag_size, logical, logical_size, hardware, hardware_size,
                c.byref(handle)))
            return cls(library, handle)
        except BaseException:
            if handle:
                library._native.aauth_fairplay_account_free(handle)
            raise

    @classmethod
    def deserialize(cls, data, *, encryption_key=None, library=None):
        from .crypto import _decode, _library
        lib = _library(library)
        raw, size = _data(_decode(data, encryption_key, lib))
        handle = c.c_void_p()
        try:
            lib._check(lib._function("aauth_fairplay_account_deserialize")(
                raw, size, c.byref(handle)))
            return cls(lib, handle)
        except BaseException:
            if handle:
                lib._native.aauth_fairplay_account_free(handle)
            raise
        finally:
            c.memset(raw, 0, size)

    @classmethod
    def load(cls, filename, *, encryption_key=None, library=None):
        from .crypto import _library, _read
        lib = _library(library)
        if encryption_key is not None:
            return cls.deserialize(_read(filename), encryption_key=encryption_key, library=lib)
        handle = c.c_void_p()
        try:
            lib._check(lib._function("aauth_fairplay_account_load")(_path(filename), c.byref(handle)))
            return cls(lib, handle)
        except BaseException:
            if handle:
                lib._native.aauth_fairplay_account_free(handle)
            raise

    def serialize(self, *, encryption_key=None) -> bytes:
        from .crypto import _encode
        self._prepare()
        raw = self._library._buffer(
            self._library._function("aauth_fairplay_account_serialize"), self._handle,
            check=self._check)
        return _encode(raw, encryption_key, self._library)

    def save(self, filename, *, encryption_key=None) -> Path:
        self._prepare()
        if encryption_key is not None:
            from .crypto import _save
            raw = self._library._buffer(
                self._library._function("aauth_fairplay_account_serialize"), self._handle,
                check=self._check)
            return _save(filename, raw, encryption_key, self._library)
        self._check(self._library._function("aauth_fairplay_account_save")(
            self._handle, _path(filename)))
        return Path(filename).expanduser().resolve()

    def add_model_key(self, key_id, key, *, preferred=False):
        self._prepare()
        key_id = _u32(key_id, "key_id")
        raw, size = _data(key)
        try:
            self._check(self._library._function("aauth_fairplay_account_add_model_key")(
                self._handle, key_id, raw, size, 1 if preferred else 0))
        finally:
            c.memset(raw, 0, size)

    def set_preferred_key(self, key_id):
        self._prepare()
        self._check(self._library._function("aauth_fairplay_account_set_preferred_key")(
            self._handle, _u32(key_id, "key_id")))

    def info(self):
        self._prepare()
        return json.loads(self._library._buffer(
            self._library._function("aauth_fairplay_account_info"), self._handle,
            check=self._check))

    def content_key(self, sinf) -> bytes:
        self._prepare()
        raw, size = _data(sinf)
        return self._library._buffer(
            self._library._function("aauth_fairplay_account_content_key"),
            self._handle, raw, size, check=self._check)

    def extract_recipe(self, sinf) -> dict:
        self._prepare()
        raw, size = _data(sinf)
        data = json.loads(self._library._buffer(
            self._library._function("aauth_fairplay_account_extract_recipe"),
            self._handle, raw, size, check=self._check))
        return {
            "content_key": base64.b64decode(data["content_key"]),
            "inner_iv": base64.b64decode(data["inner_iv"]),
            "rights": base64.b64decode(data["rights"]),
        }

    def synthesize_sinf(self, recipe, *, inner_iv=None, rights=None,
                        target_dsid=0, key_id=0, owner_name="apple-auth") -> bytes:
        self._prepare()
        if isinstance(recipe, dict):
            content_key = recipe["content_key"]
            inner_iv = recipe["inner_iv"] if inner_iv is None else inner_iv
            rights = recipe["rights"] if rights is None else rights
        else:
            content_key = recipe
        if inner_iv is None or rights is None:
            raise ValueError("inner_iv and rights are required when recipe is raw content_key bytes")
        if target_dsid != 0:
            target_dsid = _app_id(target_dsid)
        key_id = _u32(key_id, "key_id")
        key_raw, key_size = _data(content_key)
        iv_raw, iv_size = _data(inner_iv)
        rights_raw, rights_size = _data(rights)
        try:
            return self._library._buffer(
                self._library._function("aauth_fairplay_account_synthesize_sinf"),
                self._handle, key_raw, key_size, iv_raw, iv_size, rights_raw, rights_size,
                target_dsid, key_id, _utf8(owner_name, "owner_name"), check=self._check)
        finally:
            c.memset(key_raw, 0, key_size)
            c.memset(iv_raw, 0, iv_size)


def _fixed_bytes(value, expected_size, name):
    if value is None:
        return None
    raw, size = _data(value)
    if size != expected_size:
        raise ValueError(f"{name} must be exactly {expected_size} bytes")
    return raw


class SapSession(_NativeClient):
    """Low-level SAP 200 and SAP 210 (Mescal Prime) session without HTTP transport."""
    _free_name = "aauth_client_sap_free"

    def __init__(self, certificate, *, platform="android", version=200,
                 initial_entropy=None, profile_entropy=None, certificate_entropy=None,
                 library=None):
        if isinstance(platform, str):
            if platform not in SAP_PLATFORMS:
                raise ValueError(f"platform must be one of {tuple(SAP_PLATFORMS)}")
            platform_id = SAP_PLATFORMS[platform]
        elif isinstance(platform, int) and not isinstance(platform, bool) and platform in SAP_PLATFORMS.values():
            platform_id = platform
        else:
            raise ValueError(f"platform must be one of {tuple(SAP_PLATFORMS)}")
        if isinstance(version, bool) or version not in SAP_VERSIONS:
            raise ValueError(f"version must be one of {SAP_VERSIONS}")
        supplied_entropy = (initial_entropy is not None, profile_entropy is not None,
                            certificate_entropy is not None)
        if any(supplied_entropy) and not all(supplied_entropy):
            raise ValueError("Provide all three entropy buffers or omit all of them")
        cert_raw, cert_size = _data(certificate)
        init_raw = _fixed_bytes(initial_entropy, 104, "initial_entropy")
        prof_raw = _fixed_bytes(profile_entropy, 33, "profile_entropy")
        certe_raw = _fixed_bytes(certificate_entropy, 78, "certificate_entropy")
        lib = library if isinstance(library, Library) else Library(library)
        self._init_callbacks(lib)
        self._options = None
        handle = c.c_void_p()
        try:
            self._check(lib._function("aauth_client_sap_create")(
                cert_raw, cert_size, platform_id, version,
                init_raw, prof_raw, certe_raw, c.byref(handle)))
            self._handle = handle
        except BaseException:
            if handle:
                lib._function("aauth_client_sap_free")(handle)
            raise

    @property
    def version(self) -> int:
        self._prepare()
        value = c.c_uint32()
        self._check(self._library._function("aauth_client_sap_version")(self._handle, c.byref(value)))
        return value.value

    @property
    def ready(self) -> bool:
        self._prepare()
        value = c.c_int()
        self._check(self._library._function("aauth_client_sap_ready")(self._handle, c.byref(value)))
        return bool(value.value)

    @property
    def primed(self) -> bool:
        self._prepare()
        value = c.c_int()
        self._check(self._library._function("aauth_client_sap_primed")(self._handle, c.byref(value)))
        return bool(value.value)

    def request(self) -> bytes:
        self._prepare()
        return self._library._buffer(
            self._library._function("aauth_client_sap_request"), self._handle, check=self._check)

    def finish(self, reply) -> None:
        self._prepare()
        raw, size = _data(reply)
        self._check(self._library._function("aauth_client_sap_finish")(self._handle, raw, size))

    def prime(self, action=0x64, body=b"", *, nonce=None) -> bytes:
        self._prepare()
        raw, size = _data(body)
        nonce_raw = _fixed_bytes(nonce, 16, "nonce")
        return self._library._buffer(
            self._library._function("aauth_client_sap_prime"),
            self._handle, _u32(action, "action"), raw, size, nonce_raw, check=self._check)

    def verify_response(self, response, body=b"") -> None:
        self._prepare()
        resp_raw, resp_size = _data(response)
        body_raw, body_size = _data(body)
        self._check(self._library._function("aauth_client_sap_verify_response")(
            self._handle, resp_raw, resp_size, body_raw, body_size))

    def sign(self, body=b"", *, nonce=None) -> bytes:
        self._prepare()
        raw, size = _data(body)
        nonce_raw = _fixed_bytes(nonce, 16, "nonce")
        return self._library._buffer(
            self._library._function("aauth_client_sap_sign"),
            self._handle, raw, size, nonce_raw, check=self._check)


class StoreClient(_StoreOwner):
    """Standalone Store identity; protocol defaults to Android Music for compatibility."""
    _free_name = "aauth_store_client_free"

    def __init__(self, directory=None, protocol=None, *, library=None,
                 initial_state=None, encryption_key=None, transport=None, clock=None,
                 user_agent=None, client_info=None, headers=None, download_transport=None):
        from .crypto import _decode, _key
        if protocol is not None and protocol not in STORE_PROTOCOLS:
            raise ValueError(f"protocol must be one of {STORE_PROTOCOLS}")
        if directory is not None and initial_state is not None:
            raise ValueError("Restore Store snapshots into memory, without a directory")
        self._encryption_key = _key(encryption_key) if encryption_key is not None else None
        self._start(library, transport, clock)
        overrides = _DeviceHeaders(_utf8(user_agent, "User-Agent") if user_agent is not None else None,
                                   _utf8(client_info, "Client-Info") if client_info is not None else None)
        if initial_state is None:
            self.protocol = protocol or "android_music"
            if directory is None:
                self._library._function("aauth_store_client_state")
            self._create("aauth_store_client_create", _path(directory) if directory is not None else None,
                         STORE_PROTOCOLS.index(self.protocol), c.byref(self._options),
                         c.byref(overrides), _headers(headers))
        else:
            raw, size = _data(_decode(initial_state, self._encryption_key, self._library))
            self._create("aauth_store_client_from_state", raw, size, c.byref(self._options),
                         c.byref(overrides), _headers(headers))
            try:
                selected = c.c_int()
                self._check(self._library._function("aauth_store_client_protocol")(self._handle, c.byref(selected)))
                self.protocol = STORE_PROTOCOLS[selected.value]
                if protocol is not None and protocol != self.protocol:
                    raise ValueError("Store protocol differs from saved snapshot")
            except BaseException:
                self.close()
                raise

    @classmethod
    def memory(cls, *, initial_state=None, protocol=None, **options):
        """Keep Store identity/ADI in RAM; snapshots restore their original protocol."""
        return cls(protocol=protocol, initial_state=initial_state, **options)

    def serialize_state(self):
        """Snapshot identity/ADI, optionally encrypted. Serialize StoreSession separately."""
        from .crypto import _encode
        return _encode(self._bytes("aauth_store_client_state"), self._encryption_key, self._library)

    def provision(self):
        self._prepare()
        self._check(self._library._function("aauth_store_client_provision")(self._handle))

    def headers(self):
        return json.loads(self._bytes("aauth_store_client_headers"))

    def login(self, *, email, password=None, two_factor=None):
        self._prepare()
        if self.protocol == "macos_accounts":
            raise ValueError("Mac Accounts requires login_with_pet()")
        if password is None:
            password = getpass.getpass("Apple ID password: ")
        if two_factor is None:
            two_factor = lambda: input("Apple ID verification code: ").strip()

        def verify(_context, output, capacity, written):
            try:
                code = two_factor().encode("ascii")
                if len(code) > capacity:
                    raise ValueError("Verification code exceeds the callback buffer")
                c.memmove(output, code, len(code))
                written[0] = len(code)
                return 0
            except BaseException as error:
                self._callback_error = error
                return -1

        callback = _TwoFactor(verify)
        return self._session(self._library._function("aauth_store_client_login"), self._handle,
                             _utf8(email, "Apple ID"), _utf8(password, "Password"), callback, None)

    def login_with_pet(self, *, email, account, device):
        """Mac Accounts only. device is a native Client or a high-level Device."""
        self._prepare()
        device = device if isinstance(device, Client) else device._client
        device._prepare()
        if device._library is not self._library:
            raise ValueError("Store client and device must use the same Library")
        plist = account.plist() if callable(account.plist) else account.plist
        with AccountSession.from_plist(plist, library=self._library) as native:
            function = self._library._function("aauth_store_client_login_with_pet")
            result = c.c_void_p()
            try:
                status = function(self._handle, _utf8(email, "Apple ID"), native._handle,
                                  device._handle, c.byref(result))
                if device._callback_error is not None:
                    device._check(status)
                self._check(status)
                return StoreSession(self._library, result)
            except BaseException:
                if result:
                    self._library._native.aauth_store_session_free(result)
                raise

    def prime_sap(self, *, prime_url=None) -> int:
        """Establish and prime a SAP 210 (Mescal Prime) session; returns prime duration in seconds."""
        self._prepare()
        duration = c.c_int64()
        encoded_url = _utf8(prime_url, "Prime URL") if prime_url is not None else None
        self._check(self._library._function("aauth_store_client_prime_sap")(
            self._handle, encoded_url, c.byref(duration)))
        return duration.value

    def request(self, session, url, *, method="GET", body=b"", headers=None, sap_version=200):
        if isinstance(sap_version, bool) or sap_version not in SAP_VERSIONS:
            raise ValueError(f"sap_version must be one of {SAP_VERSIONS}")
        self._prepare()
        session._require_open()
        if session._library is not self._library:
            raise ValueError("Store session and client must use the same Library")
        raw_body, size = _data(body)
        request = _Request(_utf8(url, "URL"), _utf8(method, "Method"), _headers(headers), raw_body, size)
        if sap_version == 200:
            value = json.loads(self._bytes("aauth_store_client_request", session._handle, c.byref(request)))
        else:
            value = json.loads(self._bytes("aauth_store_client_request_ex", session._handle,
                                           c.byref(request), sap_version))
        return HttpResponse(value["status"], base64.b64decode(value["body"], validate=True),
                            tuple(tuple(pair) for pair in value["headers"]))

    def authorize_fairplay(self, session, *, machine_name="Mac"):
        """Run fresh machine authorization and return an imported FairPlay account."""
        self._prepare()
        session._require_open()
        if session._library is not self._library:
            raise ValueError("Store session and client must use the same Library")
        handle = c.c_void_p()
        try:
            self._check(self._library._function("aauth_store_client_authorize_fairplay")(
                self._handle, session._handle, _utf8(machine_name, "Machine name"),
                c.byref(handle)))
            return FairPlayAccount(self._library, handle)
        except BaseException:
            if handle:
                self._library._native.aauth_fairplay_account_free(handle)
            raise


class TestFlightClient(_StoreOwner):
    _free_name = "aauth_testflight_client_free"

    def __init__(self, saved_session, *, library=None, transport=None, headers=None,
                 device_model=None, device_name=None, download_transport=None, _from_cookies=False):
        self._start(library, transport)
        data, size = _data(saved_session)
        options = {"headers": json.loads(_headers(headers))}
        if device_model is not None:
            options["deviceModel"] = device_model
        if device_name is not None:
            options["deviceName"] = device_name
        function = "aauth_testflight_client_from_store_cookies" if _from_cookies else "aauth_testflight_client_create"
        self._create(function, data, size, c.byref(self._options), json.dumps(options).encode("utf-8"))
        self._set_download_transport("testflight", download_transport)

    @classmethod
    def load(cls, filename, *, encryption_key=None, **options):
        from .crypto import _read
        return cls.deserialize(_read(filename), encryption_key=encryption_key, **options)

    @classmethod
    def deserialize(cls, data, *, encryption_key=None, **options):
        from .crypto import _decode, _library
        library = _library(options.pop("library", None))
        return cls(_decode(data, encryption_key, library), library=library, **options)

    def serialize(self, *, encryption_key=None):
        from .crypto import _encode
        return _encode(self._bytes("aauth_testflight_client_serialize"), encryption_key, self._library)

    @classmethod
    def from_store_cookies(cls, context, **options):
        return cls(context, _from_cookies=True, **options)

    @classmethod
    def from_store_session(cls, session, hardware20, mac_headers, **options):
        options.setdefault("library", session._library)
        return cls.from_store_cookies(session.testflight_context(hardware20, mac_headers), **options)

    def save(self, filename, *, encryption_key=None):
        self._prepare()
        if encryption_key is not None:
            from .crypto import _save
            _save(filename, self.serialize(), encryption_key, self._library, overwrite=False)
            return
        self._check(self._library._function("aauth_testflight_client_save")(self._handle, _path(filename)))

    def catalog(self):
        return self._bytes("aauth_testflight_client_catalog")

    def install_metadata(self, bundle):
        return self._bytes("aauth_testflight_client_install_metadata", _utf8(bundle, "Bundle ID"))

    def download(self, bundle, destination, *, include_sinf=True):
        if type(include_sinf) is not bool:
            raise TypeError("include_sinf must be a bool")
        return json.loads(self._bytes("aauth_testflight_client_download_ipa", _utf8(bundle, "Bundle ID"),
                                     _path(destination), int(include_sinf)))

    def download_decrypted(self, bundle, destination, account):
        if not isinstance(account, FairPlayAccount):
            raise TypeError("account must be a FairPlayAccount")
        account._prepare()
        if account._library is not self._library:
            raise ValueError("FairPlay account and client must use the same Library")
        return json.loads(self._bytes("aauth_testflight_client_download_decrypted",
                                     _utf8(bundle, "Bundle ID"), _path(destination),
                                     account._handle))


class AppStoreIosClient(_StoreOwner):
    _free_name = "aauth_appstore_ios_client_free"

    def __init__(self, context, country=None, *, library=None, transport=None, headers=None, download_transport=None):
        if isinstance(context, StoreSession):
            if country is None:
                raise ValueError("country is required with a StoreSession")
            library = library or context._library
            context = context.ios_context(country)
        self._start(library, transport)
        data, size = _data(context)
        self._create("aauth_appstore_ios_client_create", data, size, c.byref(self._options), _headers(headers))
        self._set_download_transport("appstore_ios", download_transport)

    @classmethod
    def load(cls, filename, **options):
        return cls(Path(filename).read_bytes(), **options)

    def catalog(self, app_id):
        return self._bytes("aauth_appstore_ios_client_catalog", _app_id(app_id))

    def offer(self, app_id):
        return json.loads(self._bytes("aauth_appstore_ios_client_offer", _app_id(app_id)))

    def metadata(self, app_id):
        return self._bytes("aauth_appstore_ios_client_metadata", _app_id(app_id))

    def acquire_free(self, app_id):
        return self._bytes("aauth_appstore_ios_client_acquire_free", _app_id(app_id))

    def download(self, app_id, destination, *, include_sinf=True):
        if type(include_sinf) is not bool:
            raise TypeError("include_sinf must be a bool")
        return json.loads(self._bytes("aauth_appstore_ios_client_download_ipa", _app_id(app_id),
                                     _path(destination), int(include_sinf)))

    def set_fairplay_account(self, account):
        if not isinstance(account, FairPlayAccount):
            raise TypeError("account must be a FairPlayAccount")
        account._prepare()
        if account._library is not self._library:
            raise ValueError("FairPlay account and client must use the same Library")
        self._prepare()
        self._check(self._library._function("aauth_appstore_ios_client_set_fairplay_account")(
            self._handle, account._handle))

    def download_decrypted(self, app_id, destination, account):
        if not isinstance(account, FairPlayAccount):
            raise TypeError("account must be a FairPlayAccount")
        account._prepare()
        if account._library is not self._library:
            raise ValueError("FairPlay account and client must use the same Library")
        return json.loads(self._bytes("aauth_appstore_ios_client_download_decrypted",
                                     _app_id(app_id), _path(destination), account._handle))

    def download_signed(self, app_id, destination, target_account):
        if not isinstance(target_account, FairPlayAccount):
            raise TypeError("target_account must be a FairPlayAccount")
        target_account._prepare()
        if target_account._library is not self._library:
            raise ValueError("FairPlay account and client must use the same Library")
        return json.loads(self._bytes("aauth_appstore_ios_client_download_signed",
                                     _app_id(app_id), _path(destination),
                                     target_account._handle))


class AppStoreMacClient(_StoreOwner):
    _free_name = "aauth_appstore_mac_client_free"

    def __init__(self, session, store_directory, country, *, library=None, transport=None,
                 clock=None, user_agent=None, client_info=None, headers=None, download_transport=None):
        session._require_open()
        self._start(library or session._library, transport, clock)
        if session._library is not self._library:
            raise ValueError("Store session and client must use the same Library")
        overrides = _DeviceHeaders(_utf8(user_agent, "User-Agent") if user_agent is not None else None,
                                   _utf8(client_info, "Client-Info") if client_info is not None else None)
        self._create("aauth_appstore_mac_client_create", session._handle, _path(store_directory),
                     _utf8(country, "Country"), c.byref(self._options), c.byref(overrides), _headers(headers))
        self._set_download_transport("appstore_mac", download_transport)

    def catalog(self, app_id):
        return self._bytes("aauth_appstore_mac_client_catalog", _app_id(app_id))

    def offer(self, app_id):
        return json.loads(self._bytes("aauth_appstore_mac_client_offer", _app_id(app_id)))

    def metadata(self, app_id):
        return self._bytes("aauth_appstore_mac_client_metadata", _app_id(app_id))

    def download(self, app_id, destination):
        return json.loads(self._bytes("aauth_appstore_mac_client_download", _app_id(app_id), _path(destination), 0))

    def download_package(self, app_id, destination):
        return json.loads(self._bytes("aauth_appstore_mac_client_download", _app_id(app_id), _path(destination), 1))


class StoreTransport(_NativeClient):
    """Remove dpInfo transport per chunk, preserving FairPlay content encryption.

    Feed consecutive chunks of 32768 bytes; only the last chunk may be shorter.
    Available without the downloads feature. Serialize calls and close when done.
    """
    _free_name = "aauth_store_transport_free"

    def __init__(self, hardware, dp_info, *, kind="testflight", library=None):
        kinds = ("testflight", "appstore_mac")
        if kind not in kinds:
            raise ValueError(f"kind must be one of {kinds}")
        library = library if isinstance(library, Library) else Library(library)
        self._init_callbacks(library)
        raw, size = _data(hardware)
        info, info_size = _data(dp_info)
        try:
            self._check(library._function("aauth_store_transport_create")(
                kinds.index(kind), raw, size, info, info_size, c.byref(self._handle)))
        except BaseException:
            self.close()
            raise

    def decrypt_chunk(self, data: bytes) -> bytes:
        self._prepare()
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("data must contain bytes")
        data = bytes(data)
        if not 0 < len(data) <= 32768:
            raise ValueError("Transport chunks must contain 1..32768 bytes")
        raw, size = _data(data)
        self._check(self._library._function("aauth_store_transport_decrypt_chunk")(self._handle, raw, size))
        return bytes(raw)


def generate_kbsync(dsid, hardware, entropy=b"", *, library=None):
    library = library if isinstance(library, Library) else Library(library)
    raw, size = _data(hardware)
    seed, seed_size = _data(entropy)
    return library._buffer(library._function("aauth_generate_kbsync"), _app_id(dsid), raw, size, seed, seed_size)


def unwrap_testflight_transport(source, destination, hardware20, dp_info88, *, library=None):
    return _unwrap("aauth_unwrap_testflight_transport", source, destination, hardware20, dp_info88, library)


def unwrap_appstore_mac_package(source, destination, hardware6, dp_info88, *, library=None):
    return _unwrap("aauth_unwrap_appstore_mac_package", source, destination, hardware6, dp_info88, library)


def _unwrap(name, source, destination, hardware, dp_info, library):
    library = library if isinstance(library, Library) else Library(library)
    raw, size = _data(hardware)
    info, info_size = _data(dp_info)
    return json.loads(library._buffer(library._function(name), _path(source), _path(destination),
                                      raw, size, info, info_size))


def normalize_testflight_ipa(source, destination, expected_bundle="", *, library=None):
    library = library if isinstance(library, Library) else Library(library)
    return json.loads(library._buffer(library._function("aauth_normalize_testflight_ipa"),
        _path(source), _path(destination), _utf8(expected_bundle, "Bundle ID")))


def decrypt_fairplay_ipa(source, destination, account, *, fallback_sinf=b"", library=None):
    if not isinstance(account, FairPlayAccount):
        raise TypeError("account must be a FairPlayAccount")
    account._prepare()
    lib = library if isinstance(library, Library) else (Library(library) if library is not None else account._library)
    if account._library is not lib:
        raise ValueError("FairPlay account and operation must use the same Library")
    sinf_raw, sinf_size = _data(fallback_sinf) if fallback_sinf else (None, 0)
    return json.loads(lib._buffer(lib._function("aauth_fairplay_decrypt_ipa"),
        _path(source), _path(destination), account._handle, sinf_raw, sinf_size))


def rebind_fairplay_ipa(source, destination, source_account, target_account, *, target_key_id=0, library=None):
    if not isinstance(source_account, FairPlayAccount) or not isinstance(target_account, FairPlayAccount):
        raise TypeError("source_account and target_account must be FairPlayAccount instances")
    source_account._prepare()
    target_account._prepare()
    lib = library if isinstance(library, Library) else (Library(library) if library is not None else source_account._library)
    if source_account._library is not lib or target_account._library is not lib:
        raise ValueError("FairPlay accounts and operation must use the same Library")
    return json.loads(lib._buffer(lib._function("aauth_fairplay_rebind_ipa"),
        _path(source), _path(destination), source_account._handle, target_account._handle,
        _u32(target_key_id, "target_key_id")))


def verify_fairplay_signature_preservation(original, personalized, *, library=None):
    library = library if isinstance(library, Library) else Library(library)
    return json.loads(library._buffer(
        library._function("aauth_fairplay_verify_signature_preservation"),
        _path(original), _path(personalized)))
