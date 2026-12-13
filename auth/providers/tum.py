import base64
import hashlib
import hmac
import html
import os
import re
import struct
import time

from auth.providers.base import SSOProvider
from utils.helpers import extract_html_value


def totp_now(secret: str, digits: int = 6, period: int = 30) -> str:
    """Current RFC 6238 TOTP code (SHA1) for a base32 secret, like an authenticator app."""
    key = secret.replace(" ", "").upper()
    key = base64.b32decode(key + "=" * (-len(key) % 8))
    counter = struct.pack(">Q", int(time.time()) // period)
    digest = hmac.new(key, counter, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code % (10 ** digits)).zfill(digits)


def form_fields(page: str) -> dict:
    """All named <input> fields of a page with their values (either quote style)."""
    fields = {}
    for tag in re.findall(r'<input\b[^>]*>', page, re.S):
        name = re.search(r'\bname=["\']([^"\']+)["\']', tag)
        if not name:
            continue
        value = re.search(r'\bvalue=(?:"([^"]*)"|\'([^\']*)\')', tag)
        fields[name.group(1)] = html.unescape((value.group(1) or value.group(2) or "") if value else "")
    return fields


class TUMProvider(SSOProvider):
    """SSO provider for Technical University of Munich (TUM)."""

    name = "TUM"
    domain = "tum.de"
    available_days_ahead = 4

    def authenticate(self) -> str:
        self.session.headers.pop('x-requested-with', None)
        self.session.headers.pop('x-inertia', None)
        self.session.headers.pop('x-inertia-version', None)

        csrf_token = extract_html_value(
            self.redirect_response.text,
            r'name="csrf_token" value="([^"]+)"'
        )

        # First request to get correct CSRF token
        response = self.session.post(
            self.redirect_response.url,
            data={
                'csrf_token': csrf_token,
                'shib_idp_ls_exception.shib_idp_session_ss': '',
                'shib_idp_ls_success.shib_idp_session_ss': 'true',
                'shib_idp_ls_value.shib_idp_session_ss': '',
                'shib_idp_ls_exception.shib_idp_persistent_ss': '',
                'shib_idp_ls_success.shib_idp_persistent_ss': 'true',
                'shib_idp_ls_value.shib_idp_persistent_ss': '',
                'shib_idp_ls_supported': 'true',
                '_eventId_proceed': ''
            }
        )

        old_referer = self.session.headers.get('referer')
        self.session.headers.update({
            'referer': response.url
        })

        csrf_token = extract_html_value(
            response.text,
            r'name="csrf_token" value="([^"]+)"'
        )

        # Second request to get SAML response
        response = self.session.post(
            response.url,
            data={
                'csrf_token': csrf_token,
                'j_username': self.username,
                'j_password': self.password,
                'donotcache': '1',
                '_eventId_proceed': '',
            }
        )

        # TUM accounts with two-factor authentication get a privacyIDEA TOTP page next
        if 'name="otp"' in response.text:
            response = self._submit_totp(response)

        if "/consume" not in html.unescape(response.text):
            raise ValueError("TUM authentication failed - invalid credentials or SSO error")

        self.session.headers.update({
            'referer': old_referer
        })

        return response.text

    def _submit_totp(self, response):
        secret = os.getenv("TOTP_SECRET")
        if not secret:
            raise ValueError("TUM asks for a 2FA code - set the TOTP_SECRET secret")

        data = form_fields(response.text)
        data.update({'otp': totp_now(secret), 'mode': 'otp', '_eventId_proceed': ''})

        self.session.headers.update({'referer': response.url})
        response = self.session.post(response.url, data=data)

        if 'name="otp"' in response.text:
            raise ValueError("TUM rejected the 2FA code - check TOTP_SECRET")
        return response
