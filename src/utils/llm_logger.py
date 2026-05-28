

import json
import os
from datetime import datetime
from typing import Dict, Any, List, Optional
from loguru import logger

class LLMLogger:
    
    
    def __init__(self, log_dir: str = "logs/llm_interactions"):
        
        self.log_dir = log_dir
        os.makedirs(log_dir, exist_ok=True)
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.log_file = os.path.join(log_dir, f"llm_session_{timestamp}.jsonl")
        
        self.interactions = []
        logger.info(f"LLM Logger initialized: {self.log_file}")
    
    def log_interaction(self, 
                       module: str,
                       function: str,
                       prompt: str,
                       response: str,
                       metadata: Optional[Dict[str, Any]] = None):
        
        metadata_dict = dict(metadata or {})
        end_timestamp = datetime.now().isoformat()
        start_timestamp = metadata_dict.pop("_request_start_ts", end_timestamp)
        duration_seconds = metadata_dict.pop("_request_duration_s", 0.0)

        interaction = {
            "timestamp": start_timestamp,
            "start_timestamp": start_timestamp,
            "end_timestamp": end_timestamp,
            "duration_seconds": duration_seconds,
            "module": module,
            "function": function,
            "prompt": prompt,
            "response": response,
            "metadata": metadata_dict
        }
        
        self.interactions.append(interaction)
        
        try:
            with open(self.log_file, 'a', encoding='utf-8') as f:
                f.write(json.dumps(interaction, ensure_ascii=False) + '\n')
        except Exception as e:
            logger.error(f"Failed to write LLM log: {e}")
    
    def get_interactions(self) -> List[Dict[str, Any]]:
        
        return self.interactions
    
    def clear(self):
        
        self.interactions.clear()

_global_llm_logger: Optional[LLMLogger] = None

def get_llm_logger() -> LLMLogger:
    
    global _global_llm_logger
    if _global_llm_logger is None:
        _global_llm_logger = LLMLogger()
    return _global_llm_logger

def reset_llm_logger():
    
    global _global_llm_logger
    _global_llm_logger = LLMLogger()
    return _global_llm_logger
