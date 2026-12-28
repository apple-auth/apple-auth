"""Apple authentication, Store protocols and optional TestFlight/App Store downloads."""
from .models import DeviceInfo, DownloadResponse, HttpRequest, HttpResponse, HttpTiming, Session, TrustedPhoneNumber, Verification
from .native import AccountSession, Client, DEVICE_PLATFORMS, Library, NativeError, StoreSession, find_library
from .device import Device
from .async_device import AsyncDevice
from .store import (SapSession, StoreClient, StoreTransport, FairPlayAccount, TestFlightClient, AppStoreIosClient, AppStoreMacClient,
                    SAP_PLATFORMS, SAP_VERSIONS, STORE_PROTOCOLS, generate_kbsync, unwrap_testflight_transport,
                    normalize_testflight_ipa, unwrap_appstore_mac_package,
                    decrypt_fairplay_ipa, rebind_fairplay_ipa, verify_fairplay_signature_preservation)

__version__ = "0.1.6"
__all__ = [
    "AccountSession", "AsyncDevice", "Client", "DEVICE_PLATFORMS", "Device", "DeviceInfo", "DownloadResponse",
    "HttpRequest", "HttpResponse", "HttpTiming", "Library", "NativeError", "Session",
    "TrustedPhoneNumber", "Verification",
    "SapSession", "SAP_PLATFORMS", "SAP_VERSIONS", "StoreSession", "find_library",
    "StoreClient", "StoreTransport", "FairPlayAccount", "TestFlightClient", "AppStoreIosClient", "AppStoreMacClient",
    "STORE_PROTOCOLS", "generate_kbsync", "unwrap_testflight_transport",
    "normalize_testflight_ipa", "unwrap_appstore_mac_package",
    "decrypt_fairplay_ipa", "rebind_fairplay_ipa", "verify_fairplay_signature_preservation",
]
