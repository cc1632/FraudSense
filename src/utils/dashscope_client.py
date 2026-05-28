

import os
import requests
import json
import time
from datetime import datetime
from typing import Optional, Dict, Any, List
from loguru import logger

import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

from .llm_logger import get_llm_logger

class DashScopeClient:
    
    
    DEFAULT_API_KEY = ""
    DEFAULT_BASE_URL = "https://dashscope.aliyuncs.com/compatible-mode/v1"
    DEFAULT_MODEL = "qwen3.5-27b"
    
    def __init__(self, 
                 api_key: str = None,
                 base_url: str = None,
                 model: str = None,
                 temperature: float = 0,
                 max_tokens: int = 8192,
                 enable_search: bool = False):
        
        self.api_key = api_key or os.getenv('DASHSCOPE_API_KEY') or self.DEFAULT_API_KEY
        self.base_url = base_url or self.DEFAULT_BASE_URL
        self.model = model or self.DEFAULT_MODEL
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.enable_search = enable_search
        
        self._available = True
        
        self.llm_logger = get_llm_logger()
        
        logger.info(f"DashScope client initialized with model: {self.model}")
    
    def chat(self, 
             prompt: str,
             system_prompt: str = None,
             temperature: float = None,
             max_tokens: int = None,
             enable_search: bool = None,
             request_context: Optional[Dict[str, Any]] = None) -> str:
        
        temperature = temperature if temperature is not None else self.temperature
        max_tokens = max_tokens or self.max_tokens
        enable_search = enable_search if enable_search is not None else self.enable_search
        
        messages = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": prompt})
        
        url = f"{self.base_url}/chat/completions"
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.api_key}"
        }
        
        data = {
            "model": self.model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        
        if enable_search:
            data["enable_search"] = True
        
        max_retries = 3
        retry_delay = 2
        
        for attempt in range(max_retries):
            try:
                logger.debug(f"[DashScope] Sending request (Attempt {attempt+1}/{max_retries}), prompt length: {len(prompt)}")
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
                    
                    if "usage" in result:
                        logger.debug(f"[DashScope] Token usage: {result['usage']}")
                    
                    self.llm_logger.log_interaction(
                        module="DashScopeClient",
                        function="chat",
                        prompt=prompt,
                        response=content,
                        metadata={
                            "_request_start_ts": request_start_ts,
                            "_request_duration_s": round(time.time() - request_start_time, 4),
                            "system_prompt": system_prompt,
                            "model": self.model,
                            "temperature": temperature,
                            "max_tokens": max_tokens,
                            "enable_search": enable_search,
                            "request_context": request_context or {},
                            "usage": result.get("usage", {})
                        }
                    )
                    
                    return content or ""
                else:
                    logger.error(f"DashScope API error (Attempt {attempt+1}): {response.status_code}, {response.text}")
                    if attempt < max_retries - 1:
                        time.sleep(retry_delay)
                        continue
                    return f"ERROR: DashScope API {response.status_code}"
                
            except Exception as e:
                logger.error(f"DashScope API error (Attempt {attempt+1}): {e}")
                if attempt < max_retries - 1:
                    time.sleep(retry_delay)
                    continue
                return f"ERROR: {str(e)}"
        
        return "ERROR: Max retries exceeded"
    
    def chat_with_search(self, prompt: str, system_prompt: str = None,
                         request_context: Optional[Dict[str, Any]] = None) -> str:
        
        return self.chat(
            prompt,
            system_prompt,
            enable_search=True,
            request_context=request_context,
        )
    
    def is_available(self) -> bool:
        
        return self._available
    
    def verify_package_name(self, app_name: str, package_name: str) -> Dict:
        
        prompt = f
        
        response = self.chat_with_search(prompt)
        
        result = {
            'is_verified': False,
            'official_package': '',
            'risk_level': 'unknown',
            'reason': '',
            'raw_response': response
        }
        
        if response:
            lines = response.split('\n')
            for line in lines:
                if '官方包名' in line and '：' in line:
                    result['official_package'] = line.split('：', 1)[1].strip()
                elif '匹配结果' in line and '：' in line:
                    match_str = line.split('：', 1)[1].strip()
                    result['is_verified'] = '是' in match_str
                elif '判定理由' in line and '：' in line:
                    result['reason'] = line.split('：', 1)[1].strip()
                elif '风险评估' in line and '：' in line:
                    result['risk_level'] = line.split('：', 1)[1].strip()
        
        return result

    def chat_with_image(self, prompt: str, image_path: str = None,
                        image_base64: str = None,
                        request_context: Optional[Dict[str, Any]] = None) -> str:
        
        import base64
        
        if image_path and os.path.exists(image_path):
            with open(image_path, 'rb') as f:
                image_base64 = base64.b64encode(f.read()).decode('utf-8')
        
        if not image_base64:
            logger.error("No image provided for vision analysis")
            return ""
        
        if image_path:
            ext = os.path.splitext(image_path)[1].lower()
            if ext in ['.jpg', '.jpeg']:
                media_type = "image/jpeg"
            elif ext == '.png':
                media_type = "image/png"
            elif ext == '.gif':
                media_type = "image/gif"
            elif ext == '.webp':
                media_type = "image/webp"
            else:
                media_type = "image/png"
        else:
            media_type = "image/png"
        
        url = f"{self.base_url}/chat/completions"
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.api_key}"
        }
        
        data = {
            "model": "qwen-vl-max",  
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "image_url",
                            "image_url": {
                                "url": f"data:{media_type};base64,{image_base64}"
                            }
                        },
                        {
                            "type": "text",
                            "text": prompt
                        }
                    ]
                }
            ],
            "temperature": 0.3,
            "max_tokens": 2048,
        }
        
        max_retries = 3
        retry_delay = 2
        
        for attempt in range(max_retries):
            try:
                logger.debug(f"[DashScope Vision] Sending image analysis request (Attempt {attempt+1}/{max_retries})...")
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
                    logger.debug(f"[DashScope Vision] Analysis complete, response length: {len(content)}")
                    
                    if self.llm_logger:
                        self.llm_logger.log_interaction(
                            module="DashScopeClient",
                            function="chat_with_image",
                            prompt=prompt,
                            response=content,
                            metadata={
                                "_request_start_ts": request_start_ts,
                                "_request_duration_s": round(time.time() - request_start_time, 4),
                                "model": "qwen-vl-max",
                                "temperature": 0.3,
                                "max_tokens": 2048,
                                "has_image": True,
                                "request_context": request_context or {},
                                "usage": result.get("usage", {})
                            }
                        )
                    
                    return content or ""
                else:
                    logger.error(f"DashScope Vision API error (Attempt {attempt+1}): {response.status_code}, {response.text}")
                    if attempt < max_retries - 1:
                        time.sleep(retry_delay)
                        continue
                    return f"ERROR: Vision API {response.status_code}"
                
            except Exception as e:
                logger.error(f"DashScope Vision API error (Attempt {attempt+1}): {e}")
                if attempt < max_retries - 1:
                    time.sleep(retry_delay)
                    continue
                return f"ERROR: Vision API Exception {str(e)}"
        
        return "ERROR: Vision API Max retries exceeded"
    
    def chat_with_multiple_images(self, prompt: str, image_paths: List[str],
                                  request_context: Optional[Dict[str, Any]] = None) -> str:
        
        import base64
        
        if not image_paths:
            logger.error("No images provided for vision analysis")
            return ""
        
        image_paths = image_paths[:5]
        
        content_items = []
        
        for i, img_path in enumerate(image_paths):
            if not os.path.exists(img_path):
                logger.warning(f"Image not found: {img_path}")
                continue
            
            try:
                with open(img_path, 'rb') as f:
                    image_base64 = base64.b64encode(f.read()).decode('utf-8')
                
                ext = os.path.splitext(img_path)[1].lower()
                if ext in ['.jpg', '.jpeg']:
                    media_type = "image/jpeg"
                elif ext == '.png':
                    media_type = "image/png"
                elif ext == '.gif':
                    media_type = "image/gif"
                elif ext == '.webp':
                    media_type = "image/webp"
                else:
                    media_type = "image/png"
                
                content_items.append({
                    "type": "image_url",
                    "image_url": {
                        "url": f"data:{media_type};base64,{image_base64}"
                    }
                })
                logger.debug(f"Added image {i+1}/{len(image_paths)}: {os.path.basename(img_path)}")
            except Exception as e:
                logger.error(f"Failed to encode image {img_path}: {e}")
        
        content_items.append({
            "type": "text",
            "text": prompt
        })
        
        if not content_items or len(content_items) == 1:  
            logger.error("No valid images were encoded")
            return ""
        
        url = f"{self.base_url}/chat/completions"
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.api_key}"
        }
        
        data = {
            "model": "qwen-vl-max",  
            "messages": [
                {
                    "role": "user",
                    "content": content_items
                }
            ],
            "temperature": 0.3,
            "max_tokens": 8192,
        }
        
        max_retries = 3
        retry_delay = 2
        
        for attempt in range(max_retries):
            try:
                logger.debug(f"[DashScope Multi-Vision] Sending {len(content_items)-1} images (Attempt {attempt+1}/{max_retries})...")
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
                    logger.debug(f"[DashScope Multi-Vision] Analysis complete, response length: {len(content)}")
                    
                    if "usage" in result:
                        logger.debug(f"[DashScope] Token usage: {result['usage']}")

                    if self.llm_logger:
                        self.llm_logger.log_interaction(
                            module="DashScopeClient",
                            function="chat_with_multiple_images",
                            prompt=prompt,
                            response=content,
                            metadata={
                                "_request_start_ts": request_start_ts,
                                "_request_duration_s": round(time.time() - request_start_time, 4),
                                "model": "qwen-vl-max",
                                "temperature": 0.3,
                                "max_tokens": 8192,
                                "image_count": len(content_items) - 1,
                                "request_context": request_context or {},
                                "usage": result.get("usage", {})
                            }
                        )
                    
                    return content or ""
                else:
                    logger.error(f"DashScope Multi-Vision API error (Attempt {attempt+1}): {response.status_code}, {response.text}")
                    if attempt < max_retries - 1:
                        time.sleep(retry_delay)
                        continue
                    return f"ERROR: Multi-Vision API {response.status_code}"
                
            except Exception as e:
                logger.error(f"DashScope Multi-Vision API error (Attempt {attempt+1}): {e}")
                if attempt < max_retries - 1:
                    time.sleep(retry_delay)
                    continue
                return f"ERROR: Multi-Vision API Exception {str(e)}"
        
        return "ERROR: Multi-Vision API Max retries exceeded"

_default_client = None

def get_dashscope_client() -> DashScopeClient:
    
    global _default_client
    if _default_client is None:
        _default_client = DashScopeClient()
    return _default_client

def chat_with_dashscope(prompt: str, 
                        system_prompt: str = None,
                        enable_search: bool = False) -> str:
    
    client = get_dashscope_client()
    return client.chat(prompt, system_prompt, enable_search=enable_search)
