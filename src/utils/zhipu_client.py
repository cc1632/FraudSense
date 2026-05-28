

import os
import base64
import requests
import json
import time
from datetime import datetime
from typing import Optional, Dict, Any, List
from loguru import logger

import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

from .llm_logger import get_llm_logger

class ZhipuVisionClient:
    
    
    DEFAULT_API_KEY = "xx"
    DEFAULT_BASE_URL = "https://open.bigmodel.cn/api/paas/v4"
    DEFAULT_VISION_MODEL = "glm-4.6v"  
    
    def __init__(self,
                 api_key: str = None,
                 base_url: str = None,
                 vision_model: str = None,
                 temperature: float = 0.3,
                 max_tokens: int = 2048):
        
        self.api_key = api_key or os.getenv('ZHIPU_API_KEY') or self.DEFAULT_API_KEY
        self.base_url = base_url or self.DEFAULT_BASE_URL
        self.vision_model = vision_model or self.DEFAULT_VISION_MODEL
        self.temperature = temperature
        self.max_tokens = max_tokens
        
        self._available = True
        
        self.llm_logger = get_llm_logger()
        
        logger.info(f"ZhipuVisionClient initialized with model: {self.vision_model}")
    
    def is_available(self) -> bool:
        
        return self._available
    
    def _get_media_type(self, image_path: str) -> str:
        
        ext = os.path.splitext(image_path)[1].lower()
        mime_map = {
            '.jpg': 'image/jpeg',
            '.jpeg': 'image/jpeg',
            '.png': 'image/png',
            '.gif': 'image/gif',
            '.webp': 'image/webp',
        }
        return mime_map.get(ext, 'image/png')
    
    def _encode_image(self, image_path: str) -> Optional[str]:
        
        if not image_path or not os.path.exists(image_path):
            return None
        try:
            with open(image_path, 'rb') as f:
                return base64.b64encode(f.read()).decode('utf-8')
        except Exception as e:
            logger.error(f"Failed to encode image {image_path}: {e}")
            return None

    def _build_image_url(self, image_base64: str, media_type: str) -> str:
        
        if not image_base64:
            return ""
        if image_base64.startswith("data:image/"):
            return image_base64
        if image_base64.startswith("http://") or image_base64.startswith("https://"):
            return image_base64
        return f"data:{media_type};base64,{image_base64}"
    
    def chat_with_image(self, prompt: str, image_path: str = None,
                        image_base64: str = None,
                        request_context: Optional[Dict[str, Any]] = None) -> str:
        
        media_type = "image/png"
        if image_path and os.path.exists(image_path):
            media_type = self._get_media_type(image_path)
            image_base64 = self._encode_image(image_path)
        
        if not image_base64:
            logger.error("No image provided for vision analysis")
            return ""
        
        image_url = self._build_image_url(image_base64, media_type)

        url = f"{self.base_url}/chat/completions"
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.api_key}"
        }
        
        data = {
            "model": self.vision_model,
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "image_url",
                            "image_url": {
                                "url": image_url
                            }
                        },
                        {
                            "type": "text",
                            "text": prompt
                        }
                    ]
                }
            ],
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
        }
        
        max_retries = 3
        retry_delay = 3
        
        for attempt in range(max_retries):
            try:
                logger.debug(f"[ZhipuVision] Sending image analysis request (Attempt {attempt+1}/{max_retries})...")
                request_start_time = time.time()
                request_start_ts = datetime.now().isoformat()
                
                response = requests.post(
                    url,
                    headers=headers,
                    json=data,
                    timeout=120,
                    verify=False
                )
                
                if response.status_code == 200:
                    result = response.json()
                    content = result.get("choices", [{}])[0].get("message", {}).get("content", "")
                    logger.debug(f"[ZhipuVision] Analysis complete, response length: {len(content)}")
                    
                    if "usage" in result:
                        logger.debug(f"[ZhipuVision] Token usage: {result['usage']}")
                    
                    if self.llm_logger:
                        self.llm_logger.log_interaction(
                            module="ZhipuVisionClient",
                            function="chat_with_image",
                            prompt=prompt,
                            response=content,
                            metadata={
                                "_request_start_ts": request_start_ts,
                                "_request_duration_s": round(time.time() - request_start_time, 4),
                                "model": self.vision_model,
                                "temperature": self.temperature,
                                "max_tokens": self.max_tokens,
                                "has_image": True,
                                "request_context": request_context or {},
                                "usage": result.get("usage", {})
                            }
                        )
                    
                    return content or ""
                else:
                    error_text = response.text[:500]
                    logger.error(f"ZhipuVision API error (Attempt {attempt+1}): {response.status_code}, {error_text}")
                    if attempt < max_retries - 1:
                        time.sleep(retry_delay)
                        continue
                    return f"ERROR: ZhipuVision API {response.status_code}: {error_text}"
                
            except Exception as e:
                logger.error(f"ZhipuVision API error (Attempt {attempt+1}): {e}")
                if attempt < max_retries - 1:
                    time.sleep(retry_delay)
                    continue
                return f"ERROR: ZhipuVision API Exception {str(e)}"
        
        return "ERROR: ZhipuVision API Max retries exceeded"
    
    def chat_with_multiple_images(self, prompt: str, image_paths: List[str],
                                  request_context: Optional[Dict[str, Any]] = None) -> str:
        
        if not image_paths:
            logger.error("No images provided for vision analysis")
            return ""
        
        image_paths = image_paths[:5]
        
        content_items = []
        
        for i, img_path in enumerate(image_paths):
            if not os.path.exists(img_path):
                logger.warning(f"Image not found: {img_path}")
                continue
            
            image_base64 = self._encode_image(img_path)
            if image_base64:
                media_type = self._get_media_type(img_path)
                image_url = self._build_image_url(image_base64, media_type)
                content_items.append({
                    "type": "image_url",
                    "image_url": {
                        "url": image_url
                    }
                })
                logger.debug(f"Added image {i+1}/{len(image_paths)}: {os.path.basename(img_path)}")
        
        content_items.append({
            "type": "text",
            "text": prompt
        })
        
        if len(content_items) <= 1:  
            logger.error("No valid images were encoded")
            return ""
        
        url = f"{self.base_url}/chat/completions"
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.api_key}"
        }
        
        data = {
            "model": self.vision_model,
            "messages": [
                {
                    "role": "user",
                    "content": content_items
                }
            ],
            "temperature": self.temperature,
            "max_tokens": 8192,
        }
        
        max_retries = 3
        retry_delay = 3
        
        for attempt in range(max_retries):
            try:
                logger.debug(f"[ZhipuVision Multi] Sending {len(content_items)-1} images (Attempt {attempt+1}/{max_retries})...")
                request_start_time = time.time()
                request_start_ts = datetime.now().isoformat()
                
                response = requests.post(
                    url,
                    headers=headers,
                    json=data,
                    timeout=180,
                    verify=False
                )
                
                if response.status_code == 200:
                    result = response.json()
                    content = result.get("choices", [{}])[0].get("message", {}).get("content", "")
                    logger.debug(f"[ZhipuVision Multi] Analysis complete, response length: {len(content)}")
                    
                    if "usage" in result:
                        logger.debug(f"[ZhipuVision Multi] Token usage: {result['usage']}")
                    
                    if self.llm_logger:
                        self.llm_logger.log_interaction(
                            module="ZhipuVisionClient",
                            function="chat_with_multiple_images",
                            prompt=prompt,
                            response=content,
                            metadata={
                                "_request_start_ts": request_start_ts,
                                "_request_duration_s": round(time.time() - request_start_time, 4),
                                "model": self.vision_model,
                                "image_count": len(content_items) - 1,
                                "request_context": request_context or {},
                                "usage": result.get("usage", {})
                            }
                        )
                    
                    return content or ""
                else:
                    error_text = response.text[:500]
                    logger.error(f"ZhipuVision Multi API error (Attempt {attempt+1}): {response.status_code}, {error_text}")
                    if attempt < max_retries - 1:
                        time.sleep(retry_delay)
                        continue
                    return f"ERROR: Multi-Vision API {response.status_code}"
                
            except Exception as e:
                logger.error(f"ZhipuVision Multi API error (Attempt {attempt+1}): {e}")
                if attempt < max_retries - 1:
                    time.sleep(retry_delay)
                    continue
                return f"ERROR: Multi-Vision API Exception {str(e)}"
        
        return "ERROR: Multi-Vision API Max retries exceeded"

_default_zhipu_client = None

def get_zhipu_client() -> ZhipuVisionClient:
    
    global _default_zhipu_client
    if _default_zhipu_client is None:
        _default_zhipu_client = ZhipuVisionClient()
    return _default_zhipu_client
