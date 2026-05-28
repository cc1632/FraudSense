
import base64
import hmac
import hashlib
import json
from typing import Optional, Dict
from loguru import logger

class RC4JWTDecryptor:
    
    
    KEY7 = "H3kTiX"
    KEY8 = "keyW3ABy46"
    
    JWT_SECRET = "VFVRMQ"  
    KEY6 = "V4UEdMRTlOU3paSA"  
    
    def __init__(self):
        self.rc4_key = self.KEY7 + self.KEY8  
        
        try:
            self.jwt_secret = self._safe_url_base64_decode(self._safe_url_base64_decode(self.JWT_SECRET) + self.KEY6)
        except Exception as e:
            logger.warning(f"JWT密钥解码失败: {e}")
            self.jwt_secret = None
    
    def _rc4_init_key(self, key: str) -> bytearray:
        
        key_bytes = key.encode('utf-8')
        S = bytearray(range(256))
        
        j = 0
        for i in range(256):
            j = (j + S[i] + key_bytes[i % len(key_bytes)]) % 256
            S[i], S[j] = S[j], S[i]
        
        return S
    
    def _rc4_crypt(self, data: bytes, key: str) -> bytes:
        
        S = self._rc4_init_key(key)
        result = bytearray()
        
        i = j = 0
        for byte in data:
            i = (i + 1) % 256
            j = (j + S[i]) % 256
            S[i], S[j] = S[j], S[i]
            k = S[(S[i] + S[j]) % 256]
            result.append(byte ^ k)
        
        return bytes(result)
    
    def _safe_url_base64_decode(self, text: str) -> str:
        
        text = text.replace('-', '+').replace('_', '/')
        
        padding = len(text) % 4
        if padding > 0:
            text += '=' * (4 - padding)
        
        try:
            return base64.b64decode(text).decode('utf-8')
        except Exception as e:
            logger.debug(f"Base64解码失败: {e}")
            return ""
    
    def _rc4_base64_decode(self, text: str) -> bytes:
        
        text = text.rstrip('%')
        
        text = text.replace('-', '+').replace('_', '/')
        
        padding = len(text) % 4
        if padding > 0:
            text += '=' * (4 - padding)
        
        return base64.b64decode(text)
    
    def _verify_jwt_signature(self, header_payload: str, signature: str, secret: str) -> bool:
        
        try:
            mac = hmac.new(secret.encode('utf-8'), header_payload.encode('utf-8'), hashlib.md5)
            expected_sig = base64.b64encode(mac.digest()).decode('utf-8')
            expected_sig = expected_sig.replace('+', '-').replace('/', '_').replace('=', '')
            
            return expected_sig == signature
        except Exception as e:
            logger.debug(f"JWT签名验证失败: {e}")
            return False
    
    def decrypt(self, encrypted_text: str) -> Optional[Dict]:
        
        try:
            logger.debug("开始RC4解密...")
            encrypted_bytes = self._rc4_base64_decode(encrypted_text.strip())
            decrypted_bytes = self._rc4_crypt(encrypted_bytes, self.rc4_key)
            jwt_token = decrypted_bytes.decode('utf-8')
            
            logger.debug(f"RC4解密成功,JWT token长度: {len(jwt_token)}")
            
            parts = jwt_token.split('.')
            if len(parts) != 3:
                logger.warning(f"JWT格式错误,parts数量: {len(parts)}")
                return None
            
            header_b64, payload_b64, signature = parts
            
            if self.jwt_secret:
                if not self._verify_jwt_signature(f"{header_b64}.{payload_b64}", signature, self.jwt_secret):
                    logger.warning("JWT签名验证失败")
            
            payload_json = self._safe_url_base64_decode(payload_b64)
            
            if not payload_json:
                logger.warning("Payload解码失败")
                return None
            
            config_data = json.loads(payload_json)
            logger.success(f" 解密成功,配置项数量: {len(config_data) if isinstance(config_data, dict) else 0}")
            
            return config_data
        
        except Exception as e:
            logger.debug(f"RC4+JWT解密失败: {e}")
            return None

def test_decryption():
    
    test_encrypted = "SHZnaEcJfDObrtknQMQl67B2GixHDGrIl821OY72E-AAxmFGYLVewVmLkmRWFybJHYRfMjGy2K8PZVEzNCDEA0aubKeZd3s3SJBg7XpxtlGzspDF8JxbBOxJxpgg2eSeisKB8M_mhB3m2ZttqLLK5-NfzoUGUAzO2PhFf9dXAqlRGBktszr6ozYKIasigOJuoji18pQI7Yr5oq-iNfugIUDYcguO-SPUCR3mlbWyECvhmXZWu3SoYkC61b5LtPaRbWcevkeBXuVI1MgFmmC3fqMBckuodtI3ZkBRawInl5XTknKNflhFYOCe1iI6joD6ApOxFQ12CRqOgddGAG3FJ0HPpNkPNXAK04C0v6mjNDbBljvMmGu9JtdWtEAvutAvFL57nTt6m34E2qKqWP5nmmOUoYNHytkAdzv_E69hqy7VuW6d0maRpAni0zNHsxaVyZUcuF1D_gbR-Uq-QiEl3oA4YGQlCP06hMn1HGCDoYHNZ0oIjFNkGToaQiadL8t64_2at2-2_t-AUwnHzLQGwzWiyRUsYlQ5K7B4hWuUxgGwT0Jh6txRZIunaphb1PgGzm35OC_Aeq7BPDYeMhYDwL_leKMnYsTnRHpOlqwJYO3W1ucN3M_I_CdPAsJsIrtfMkGSMUbc54pPVVNmyI8ZpRI5g-As8UsuSXDBEbJvVVyMvw%"
    
    decryptor = RC4JWTDecryptor()
    result = decryptor.decrypt(test_encrypted)
    
    if result:
        print(" 解密成功!")
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(" 解密失败")

if __name__ == "__main__":
    test_decryption()
