

import os
import json
import time
import urllib3
import requests
from datetime import datetime
from typing import Optional, Dict, Any
from loguru import logger

from .llm_logger import get_llm_logger

_HTTP_POOL = urllib3.PoolManager(num_pools=4, maxsize=8, retries=False)

class LocalLLMClient:
    

    DEFAULT_BASE_URL = "http://127.0.0.1:18000/v1"
    DEFAULT_MODEL = "Qwen/Qwen3.5-27B"

    def __init__(
        self,
        base_url: str = None,
        model: str = None,
        temperature: float = 0,
        max_tokens: int = 8192,
        timeout: int = 300,
    ):
        self.base_url = (base_url or os.getenv("LOCAL_LLM_BASE_URL") or self.DEFAULT_BASE_URL).rstrip("/")
        self.model = model or os.getenv("LOCAL_LLM_MODEL") or self.DEFAULT_MODEL
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.timeout = timeout
        self._available = True

        self.llm_logger = get_llm_logger()
        logger.info(f"LocalLLMClient initialized: {self.base_url}, model={self.model}")

    def chat(
        self,
        prompt: str,
        system_prompt: str = None,
        temperature: float = None,
        max_tokens: int = None,
        enable_search: bool = None,       
        request_context: Optional[Dict[str, Any]] = None,
    ) -> str:
        temperature = temperature if temperature is not None else self.temperature
        max_tokens = max_tokens or self.max_tokens

        messages = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": prompt})

        payload = {
            "model": self.model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
            "chat_template_kwargs": {"enable_thinking": False},
        }

        url = f"{self.base_url}/chat/completions"
        max_retries = 3
        retry_delay = 3

        for attempt in range(max_retries):
            try:
                logger.debug(f"[LocalLLM] Attempt {attempt+1}/{max_retries}, prompt_len={len(prompt)}")
                request_start_time = time.time()
                request_start_ts = datetime.now().isoformat()

                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                resp = _HTTP_POOL.request(
                    "POST", url, body=body,
                    headers={"Content-Type": "application/json"},
                    timeout=float(self.timeout),
                )

                if resp.status == 200:
                    result = json.loads(resp.data)

                    if isinstance(result.get("error"), dict):
                        err_msg = str(result["error"].get("message", ""))
                        if "maximum context length" in err_msg.lower() or "exceed" in err_msg.lower():
                            lowered = max(256, max_tokens - 512)
                            if lowered < max_tokens:
                                logger.warning(f"[LocalLLM] Context exceeded, retry with max_tokens={lowered}")
                                max_tokens = lowered
                                payload["max_tokens"] = max_tokens
                                time.sleep(1)
                                continue
                        return f"ERROR: {err_msg}"

                    content = result.get("choices", [{}])[0].get("message", {}).get("content", "")
                    usage = result.get("usage", {})
                    if usage:
                        logger.debug(f"[LocalLLM] Token usage: {usage}")

                    self.llm_logger.log_interaction(
                        module="LocalLLMClient",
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
                            "request_context": request_context or {},
                            "usage": usage,
                        },
                    )
                    return content or ""
                else:
                    resp_text = resp.data.decode('utf-8', errors='replace')[:300] if resp.data else ''
                    logger.error(f"[LocalLLM] HTTP {resp.status}: {resp_text}")

                    if resp.status == 400 and attempt < max_retries - 1:
                        old_len = len(prompt)
                        target_chars = 6000  
                        if old_len > target_chars:
                            prompt = prompt[:2000] + "\n\n...(内容过长已截断)...\n\n" + prompt[-3500:]
                            max_tokens = min(max_tokens, 512)
                            payload["max_tokens"] = max_tokens
                            payload["messages"][-1]["content"] = prompt
                            logger.warning(f"[LocalLLM] 400 error, truncating prompt {old_len}->{len(prompt)} chars, max_tokens={max_tokens}")
                            time.sleep(1)
                            continue
                        elif max_tokens > 256:
                            max_tokens = 256
                            payload["max_tokens"] = max_tokens
                            logger.warning(f"[LocalLLM] 400 error, reducing max_tokens to {max_tokens}")
                            time.sleep(1)
                            continue

                    if attempt < max_retries - 1:
                        time.sleep(retry_delay)
                        continue
                    return f"ERROR: LocalLLM API {resp.status}"

            except urllib3.exceptions.TimeoutError:
                logger.error(f"[LocalLLM] Timeout ({self.timeout}s) attempt {attempt+1}")
                if attempt < max_retries - 1:
                    time.sleep(retry_delay)
                    continue
                return "ERROR: LocalLLM request timeout"
            except urllib3.exceptions.HTTPError as e:
                logger.error(f"[LocalLLM] Connection error: {e}")
                if attempt < max_retries - 1:
                    time.sleep(retry_delay)
                    continue
                return f"ERROR: LocalLLM connection failed - {e}"
            except Exception as e:
                logger.error(f"[LocalLLM] Unexpected error: {e}")
                if attempt < max_retries - 1:
                    time.sleep(retry_delay)
                    continue
                return f"ERROR: {str(e)}"

        return "ERROR: Max retries exceeded"

    def chat_with_search(
        self,
        prompt: str,
        system_prompt: str = None,
        request_context: Optional[Dict[str, Any]] = None,
    ) -> str:
        
        logger.warning("[LocalLLM] chat_with_search called but local model has no search. Falling back to plain chat.")
        return self.chat(prompt, system_prompt, request_context=request_context)

    def is_available(self) -> bool:
        
        try:
            resp = _HTTP_POOL.request("GET", f"{self.base_url}/models", timeout=5.0)
            return resp.status == 200
        except Exception:
            return False

def get_local_llm_client(**kwargs) -> LocalLLMClient:
    
    return LocalLLMClient(**kwargs)
