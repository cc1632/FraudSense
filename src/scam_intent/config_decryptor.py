

import os
import re
import json
import base64
from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass
from loguru import logger

try:
    from Crypto.Cipher import AES
    from Crypto.Util.Padding import unpad
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False
    logger.warning("PyCryptodome not installed, AES decryption unavailable")

@dataclass
class DecryptionResult:
    
    success: bool
    original_content: str
    decrypted_content: str = ""
    method: str = ""
    confidence: float = 0.0
    extracted_urls: List[str] = None
    extracted_data: Dict = None
    
    def __post_init__(self):
        if self.extracted_urls is None:
            self.extracted_urls = []
        if self.extracted_data is None:
            self.extracted_data = {}

class ConfigDecryptor:
    
    
    def __init__(self):
        
        self._init_common_keys()
        self._init_encoding_patterns()
    
    def _init_common_keys(self):
        
        
        self.common_aes_keys = [
            b'1234567890123456',
            b'0000000000000000',
            b'abcdefghijklmnop',
            b'1234567812345678',
            b'8888888888888888',
            b'0123456789abcdef',
            b'ffffffffffffffff',
            b'android_secret_k',
            b'app_config_key__',
        ]
        
        self.common_aes_ivs = [
            b'0000000000000000',
            b'1234567890123456',
            b'abcdefghijklmnop',
            b'\x00' * 16,
        ]
        
        self.common_xor_keys = [
            0x5A, 0xA5, 0xFF, 0x12, 0x34, 0x56, 0x78, 0x9A,
            0xAB, 0xCD, 0xEF, 0x00, 0x11, 0x22, 0x33,
        ]
        
        self.common_xor_string_keys = [
            'secret', 'password', 'key123', 'config',
            'app', 'android', 'mobile', 'data',
        ]
    
    def _init_encoding_patterns(self):
        
        
        self.encoding_patterns = {
            'base64': r'^[A-Za-z0-9+/]{20,}={0,2}$',
            'base64_url': r'^[A-Za-z0-9_-]{20,}$',
            'hex': r'^[0-9A-Fa-f]{32,}$',
            'unicode_escape': r'\\u[0-9A-Fa-f]{4}',
        }
    
    def decrypt(self, content: str, filename: str = "") -> DecryptionResult:
        
        content = content.strip()
        
        if not content:
            return DecryptionResult(success=False, original_content=content)
        
        if self._is_plaintext(content):
            return DecryptionResult(
                success=True,
                original_content=content,
                decrypted_content=content,
                method="plaintext",
                confidence=1.0
            )
        
        methods = [
            self._try_base64,
            self._try_double_base64,
            self._try_hex,
            self._try_base64_hex,
            self._try_unicode_escape,
            self._try_xor,
            self._try_xor_string,
            self._try_reverse,
            self._try_rot13,
        ]
        
        if HAS_CRYPTO:
            methods.extend([
                self._try_aes_ecb,
                self._try_aes_cbc,
            ])
        
        for method in methods:
            try:
                result = method(content)
                if result and result.success:
                    result.extracted_urls = self._extract_urls(result.decrypted_content)
                    result.extracted_data = self._parse_json(result.decrypted_content)
                    return result
            except Exception as e:
                logger.debug(f"Decryption method failed: {e}")
        
        return DecryptionResult(success=False, original_content=content)
    
    def _is_plaintext(self, content: str) -> bool:
        
        try:
            json.loads(content)
            return True
        except:
            pass
        
        if content.startswith('<?xml') or content.startswith('<'):
            return True
        
        if 'http://' in content or 'https://' in content:
            if not re.match(self.encoding_patterns['base64'], content):
                return True
        
        return False
    
    def _try_base64(self, content: str) -> Optional[DecryptionResult]:
        
        if not re.match(self.encoding_patterns['base64'], content):
            return None
        
        try:
            decoded = base64.b64decode(content)
            text = decoded.decode('utf-8')
            
            if self._is_valid_decryption(text):
                return DecryptionResult(
                    success=True,
                    original_content=content,
                    decrypted_content=text,
                    method="Base64",
                    confidence=0.9
                )
        except:
            pass
        
        return None
    
    def _try_double_base64(self, content: str) -> Optional[DecryptionResult]:
        
        try:
            decoded1 = base64.b64decode(content)
            decoded2 = base64.b64decode(decoded1)
            text = decoded2.decode('utf-8')
            
            if self._is_valid_decryption(text):
                return DecryptionResult(
                    success=True,
                    original_content=content,
                    decrypted_content=text,
                    method="Double Base64",
                    confidence=0.85
                )
        except:
            pass
        
        return None
    
    def _try_hex(self, content: str) -> Optional[DecryptionResult]:
        
        if not re.match(self.encoding_patterns['hex'], content):
            return None
        
        try:
            decoded = bytes.fromhex(content)
            text = decoded.decode('utf-8')
            
            if self._is_valid_decryption(text):
                return DecryptionResult(
                    success=True,
                    original_content=content,
                    decrypted_content=text,
                    method="Hex",
                    confidence=0.9
                )
        except:
            pass
        
        return None
    
    def _try_base64_hex(self, content: str) -> Optional[DecryptionResult]:
        
        try:
            decoded1 = base64.b64decode(content)
            if re.match(rb'^[0-9A-Fa-f]+$', decoded1):
                decoded2 = bytes.fromhex(decoded1.decode())
                text = decoded2.decode('utf-8')
                
                if self._is_valid_decryption(text):
                    return DecryptionResult(
                        success=True,
                        original_content=content,
                        decrypted_content=text,
                        method="Base64 + Hex",
                        confidence=0.8
                    )
        except:
            pass
        
        return None
    
    def _try_unicode_escape(self, content: str) -> Optional[DecryptionResult]:
        
        if not re.search(self.encoding_patterns['unicode_escape'], content):
            return None
        
        try:
            text = content.encode('utf-8').decode('unicode_escape')
            
            if self._is_valid_decryption(text):
                return DecryptionResult(
                    success=True,
                    original_content=content,
                    decrypted_content=text,
                    method="Unicode Escape",
                    confidence=0.95
                )
        except:
            pass
        
        return None
    
    def _try_xor(self, content: str) -> Optional[DecryptionResult]:
        
        try:
            data = content.encode('latin-1')
        except:
            return None
        
        for key in self.common_xor_keys:
            try:
                decoded = bytes([b ^ key for b in data])
                text = decoded.decode('utf-8')
                
                if self._is_valid_decryption(text):
                    return DecryptionResult(
                        success=True,
                        original_content=content,
                        decrypted_content=text,
                        method=f"XOR (key=0x{key:02X})",
                        confidence=0.7
                    )
            except:
                pass
        
        return None
    
    def _try_xor_string(self, content: str) -> Optional[DecryptionResult]:
        
        try:
            data = content.encode('latin-1')
        except:
            return None
        
        for key_str in self.common_xor_string_keys:
            try:
                key = key_str.encode('latin-1')
                decoded = bytes([data[i] ^ key[i % len(key)] for i in range(len(data))])
                text = decoded.decode('utf-8')
                
                if self._is_valid_decryption(text):
                    return DecryptionResult(
                        success=True,
                        original_content=content,
                        decrypted_content=text,
                        method=f"XOR (key='{key_str}')",
                        confidence=0.65
                    )
            except:
                pass
        
        return None
    
    def _try_reverse(self, content: str) -> Optional[DecryptionResult]:
        
        try:
            reversed_content = content[::-1]
            decoded = base64.b64decode(reversed_content)
            text = decoded.decode('utf-8')
            
            if self._is_valid_decryption(text):
                return DecryptionResult(
                    success=True,
                    original_content=content,
                    decrypted_content=text,
                    method="Reverse + Base64",
                    confidence=0.6
                )
        except:
            pass
        
        return None
    
    def _try_rot13(self, content: str) -> Optional[DecryptionResult]:
        
        try:
            import codecs
            text = codecs.decode(content, 'rot_13')
            
            if self._is_valid_decryption(text):
                return DecryptionResult(
                    success=True,
                    original_content=content,
                    decrypted_content=text,
                    method="ROT13",
                    confidence=0.5
                )
        except:
            pass
        
        return None
    
    def _try_aes_ecb(self, content: str) -> Optional[DecryptionResult]:
        
        if not HAS_CRYPTO:
            return None
        
        try:
            data = base64.b64decode(content)
        except:
            try:
                data = bytes.fromhex(content)
            except:
                return None
        
        for key in self.common_aes_keys:
            try:
                cipher = AES.new(key, AES.MODE_ECB)
                decrypted = unpad(cipher.decrypt(data), AES.block_size)
                text = decrypted.decode('utf-8')
                
                if self._is_valid_decryption(text):
                    return DecryptionResult(
                        success=True,
                        original_content=content,
                        decrypted_content=text,
                        method=f"AES ECB (key={key[:8].decode()}...)",
                        confidence=0.75
                    )
            except:
                pass
        
        return None
    
    def _try_aes_cbc(self, content: str) -> Optional[DecryptionResult]:
        
        if not HAS_CRYPTO:
            return None
        
        try:
            data = base64.b64decode(content)
        except:
            try:
                data = bytes.fromhex(content)
            except:
                return None
        
        for key in self.common_aes_keys:
            for iv in self.common_aes_ivs:
                try:
                    cipher = AES.new(key, AES.MODE_CBC, iv)
                    decrypted = unpad(cipher.decrypt(data), AES.block_size)
                    text = decrypted.decode('utf-8')
                    
                    if self._is_valid_decryption(text):
                        return DecryptionResult(
                            success=True,
                            original_content=content,
                            decrypted_content=text,
                            method=f"AES CBC (key={key[:8].decode()}...)",
                            confidence=0.7
                        )
                except:
                    pass
        
        return None
    
    def _is_valid_decryption(self, text: str) -> bool:
        
        if not text or len(text) < 5:
            return False
        
        printable = sum(1 for c in text if c.isprintable() or c.isspace())
        if printable / len(text) < 0.8:
            return False
        
        if 'http' in text.lower():
            return True
        
        try:
            json.loads(text)
            return True
        except:
            pass
        
        meaningful_keywords = [
            'config', 'url', 'api', 'server', 'host', 'domain',
            'key', 'token', 'secret', 'password', 'user',
            '配置', '服务器', '接口', '线路', '地址',
        ]
        
        text_lower = text.lower()
        for keyword in meaningful_keywords:
            if keyword in text_lower:
                return True
        
        return False
    
    def _extract_urls(self, text: str) -> List[str]:
        
        url_pattern = r'https?://[a-zA-Z0-9\-._~:/?#\[\]@!$&\'()*+,;=%]+'
        urls = re.findall(url_pattern, text)
        
        cleaned = []
        for url in urls:
            url = url.rstrip('.,;:')
            if len(url) >= 10:
                cleaned.append(url)
        
        return list(set(cleaned))
    
    def _parse_json(self, text: str) -> Dict:
        
        try:
            return json.loads(text)
        except:
            return {}

def decrypt_config(content: str, filename: str = "") -> DecryptionResult:
    
    decryptor = ConfigDecryptor()
    return decryptor.decrypt(content, filename)
