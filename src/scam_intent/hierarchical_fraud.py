#!/usr/bin/env python3
import os
import re
import json
import zipfile
import hashlib
import ipaddress
import threading
from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass, field
from enum import Enum
from datetime import datetime
from loguru import logger
import base64
import urllib.request
from urllib.parse import urlparse

try:
    import maxminddb
except ImportError:
    maxminddb = None


from .config_decryptor import ConfigDecryptor
from .custom_decryptors import RC4JWTDecryptor


try:
    from .test import APKExtractor as BestAssetAPKExtractor
except ImportError:
    try:
        from src.scam_intent.test import APKExtractor as BestAssetAPKExtractor
    except ImportError:
        BestAssetAPKExtractor = None


try:
    from src.utils.zhipu_client import ZhipuVisionClient, get_zhipu_client
except ImportError:
    try:
        from utils.zhipu_client import ZhipuVisionClient, get_zhipu_client
    except ImportError:
        ZhipuVisionClient = None
        get_zhipu_client = None


try:
    from src.utils.local_llm_client import LocalLLMClient, get_local_llm_client
except ImportError:
    try:
        from utils.local_llm_client import LocalLLMClient, get_local_llm_client
    except ImportError:
        LocalLLMClient = None
        get_local_llm_client = None


class FraudCategory(Enum):
    
    
    SECURITIES_FUTURES = "证券期货基金"
    CRYPTOCURRENCY = "数字货币交易"
    FILM_INVESTMENT = "影视文化投资"
    TECH_INVESTMENT = "科技创新投资"
    
    GOVERNMENT_FUNDING = "政府资助项目"
    HEALTHCARE_PENSION = "养老医疗福利"
    REFUND_SERVICE = "退款清退服务"
    
    SHOPPING_REBATE = "购物返利"
    GIG_TASK = "兼职任务平台"
    
    ENTERPRISE_COMM = "企业办公通讯"
    CUSTOMER_SERVICE = "客服聊天工具"
    PAYMENT_WALLET = "支付钱包工具"
    
    BENIGN = "良性应用"
    UNCERTAIN = "待定"


class DecisionResult(Enum):
    
    REQUEST_FAILED = "请求失败"
    SCAM = "诈骗APP"
    SUSPICIOUS = "可疑APP"
    BENIGN = "良性APP"
    NEED_DEEPER = "需深入分析"
    UNCERTAIN = "待定"


@dataclass
class StageAnalysisResult:
    
    stage_name: str
    decision: DecisionResult
    reasoning: str
    key_findings: List[str] = field(default_factory=list)
    should_continue: bool = True
    raw_llm_prompt: str = ""
    raw_llm_response: str = ""


@dataclass 
class FraudDetectionResult:
    
    
    apk_path: str = ""
    app_name: str = ""
    package_name: str = ""
    version_name: str = ""
    version_code: str = ""
    target_sdk: str = ""
    
    
    final_decision: DecisionResult = DecisionResult.UNCERTAIN
    fraud_category: FraudCategory = FraudCategory.UNCERTAIN
    
    
    stage1_result: Optional[StageAnalysisResult] = None
    stage2_result: Optional[StageAnalysisResult] = None
    stage3_result: Optional[StageAnalysisResult] = None
    
    
    icon_description: str = ""
    icon_path: str = ""
    homepage_paths: List[str] = field(default_factory=list)
    detected_framework: str = ""
    extracted_urls: List[str] = field(default_factory=list)
    suspicious_strings: List[str] = field(default_factory=list)
    
    
    decryption_results: Dict = field(default_factory=dict)
    
    
    evidence_review_triggered: bool = False
    evidence_review_reason: str = ""
    evidence_review_result: str = ""
    
    
    llm_interactions: List[Dict] = field(default_factory=list)
    
    
    reasoning_chain: List[str] = field(default_factory=list)
    
    
    analysis_time: str = ""
    stages_executed: int = 0
    llm_request_failed: bool = False
    llm_request_error: str = ""

class HierarchicalFraudDetector:
    







    
    
    
    SCAM_CATEGORY_PATTERNS = """
-证券期货基金类：APP功能涉及股票、期货、基金投资等金融理财或投资项目
-数字货币交易类：APP功能涉及虚拟币交易、挖矿、USDT/ETH/BTC等
-影视文化投资类：APP以投资影视项目、文化产业、短剧电影、传媒媒体行业伪装
-科技创新投资类：APP以芯片、AI（重点）、科创公司、数字、商务供应链等科创项目为名伪装
-政府资助项目类：APP冒充三农类、国家重大战略政策、国家补贴、借助国家政府权威的圆梦类项目
-养老医疗福利类：APP以养老保障、医疗补助、传统文化弘扬传播相关诈骗
-退款清退服务类：APP以帮助退款、清退维权、315等名义
购物返利类：APP以返利、红包、低价抢购为名的虚假购物平台
兼职任务平台类APP伪装成每日打卡赚钱、农场牧场果园等养殖的任务（重点）佣金类平台
企业办公通讯类：APP伪装成内部办公工具、或者私密通信形式实施精准诈骗
客服聊天工具类：APP伪装成虚假小众客服聊天系统用于沟通
支付钱包工具类：APP伪装成支付工具、私密钱包、加密钱包形式
"""
    
    
    KNOWN_BRANDS = [
        "华为", "小米", "腾讯", "阿里", "百度", "京东", "OPPO", "VIVO",
        "工商银行", "建设银行", "农业银行", "中国银行", "招商银行",
        "支付宝", "微信", "抖音", "快手", "美团", "饿了么",
        "淘宝", "天猫", "拼多多", "苏宁", "唯品会",
        "移动", "联通", "电信", "国家", "中央", "公安", "税务"
    ]

    
    ICON_HIDDEN_XML_MARKER = "__ICON_HIDDEN_XML__"

    DEFAULT_MODULE_ABLATION = {
        "stage1": True,
        "stage2": True,
        "stage3": True,
        "evidence_review": True,
    }

    DEFAULT_FEATURE_ABLATION = {
        "text": False,
        "brand_verification": False,
        "multimodal": False,
        "framework_functionality": False,
        "encryption_obfuscation": False,
    }

    
    UNI_PACKAGE_SIGNATURE_RE = re.compile(r'(^|\.)uni\.UNI[0-9A-F]{7}($|\.)')
    
    def __init__(self, dashscope_client=None, zhipu_client=None, config_path: str = "config/config.yaml",
                 ablation_config: Optional[Dict[str, bool]] = None,
                 feature_ablation: Optional[Dict[str, bool]] = None,
                 enable_multimodal_cache: bool = True,
                 multimodal_cache_dir: str = "data/outputs/multimodal_cache",
                 local_llm_client=None,
                 external_cache_dir: str = ""):
        
        self.dashscope_client = dashscope_client
        self.zhipu_client = zhipu_client
        self.local_llm_client = local_llm_client
        self.external_cache_dir = external_cache_dir or ""
        self.config_decryptor = ConfigDecryptor()
        self.rc4jwt_decryptor = RC4JWTDecryptor()  
        self.ablation_config = dict(self.DEFAULT_MODULE_ABLATION)
        if ablation_config:
            self.ablation_config.update(ablation_config)
        self.feature_ablation = dict(self.DEFAULT_FEATURE_ABLATION)
        if feature_ablation:
            self.feature_ablation.update(feature_ablation)
        self.enable_multimodal_cache = bool(enable_multimodal_cache)
        self.multimodal_cache_dir = multimodal_cache_dir
        if self.enable_multimodal_cache:
            os.makedirs(self.multimodal_cache_dir, exist_ok=True)
        
        
        self.llm_interactions = []
        self.current_apk_path = ""
        self.current_app_name = ""
        self.current_package_name = ""
        self._best_asset_cache = {}
        self.vision_history_path = os.path.join(
            self.multimodal_cache_dir,
            "vision_preparse_history.jsonl"
        )
        self.geoip_db_path = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "..", "..", "data", "GeoLite2-Country.mmdb")
        )
        self._geoip_reader = None
        self._geoip_download_attempted = False
        
        
        if not local_llm_client:
            try:
                if LocalLLMClient is not None:
                    self.local_llm_client = LocalLLMClient()
                    if self.local_llm_client.is_available():
                        logger.info("LocalLLM client initialized (Qwen3.5-27B local vLLM for text analysis)")
                    else:
                        logger.warning("LocalLLM service not reachable, will fallback to DashScope for text")
                        self.local_llm_client = None
                else:
                    logger.warning("LocalLLMClient module not available")
            except Exception as e:
                logger.warning(f"Failed to initialize LocalLLM client: {e}")
                self.local_llm_client = None

        
        if not dashscope_client:
            try:
                from src.utils.dashscope_client import DashScopeClient
                self.dashscope_client = DashScopeClient()
                logger.info("DashScope client initialized (cloud Qwen3.5-27B for search & fallback)")
            except Exception as e:
                logger.error(f"Failed to initialize DashScope client: {e}")
        
        
        if not zhipu_client:
            try:
                if ZhipuVisionClient:
                    self.zhipu_client = ZhipuVisionClient()
                    logger.info("ZhipuVision client initialized (GLM-4V for image analysis)")
                else:
                    logger.warning("ZhipuVisionClient not available, image analysis will fallback to DashScope")
            except Exception as e:
                logger.error(f"Failed to initialize ZhipuVision client: {e}")
        
        logger.info("HierarchicalFraudDetector initialized - 3-stage architecture")
        logger.info(f"  Text model (primary): {'LocalLLM (vLLM)' if self.local_llm_client else 'DashScope (cloud)'}")
        logger.info(f"  Search model: DashScope (cloud, enable_search=True)")
        logger.info(f"  Vision model: {'GLM-4V (ZhipuAI)' if self.zhipu_client else 'DashScope Qwen-VL (fallback)'}")
        if self.external_cache_dir:
            logger.info(f"  External cache dir: {self.external_cache_dir}")
        if self.enable_multimodal_cache:
            logger.info(f"  Multimodal cache: enabled ({self.multimodal_cache_dir})")

    
    _GLOBAL_ASSET_CACHE = {}
    _GLOBAL_ASSET_LOCK = threading.Lock()

    def _extract_best_assets_with_test_extractor(self, apk_path: str, output_base_dir: str = None) -> Dict[str, str]:
        



        if apk_path in self._best_asset_cache:
            return self._best_asset_cache[apk_path]

        
        with self._GLOBAL_ASSET_LOCK:
            if apk_path in self._GLOBAL_ASSET_CACHE:
                self._best_asset_cache[apk_path] = self._GLOBAL_ASSET_CACHE[apk_path]
                return self._GLOBAL_ASSET_CACHE[apk_path]

        assets = {
            "best_icon": "",
            "best_launch_image": "",
        }

        if not BestAssetAPKExtractor:
            self._best_asset_cache[apk_path] = assets
            return assets

        try:
            output_root = output_base_dir if output_base_dir else "data/images/extracted"
            extractor = BestAssetAPKExtractor(apk_path, output_root)
            
            if self.current_package_name:
                extractor.info["package"] = self.current_package_name
            if self.current_app_name:
                extractor.info["app_name"] = self.current_app_name
            extracted = extractor.run()

            best_icon = extracted.get("best_icon", "")
            best_launch = extracted.get("best_launch_image", "")

            if best_icon and os.path.exists(best_icon):
                assets["best_icon"] = best_icon
            if best_launch and os.path.exists(best_launch):
                assets["best_launch_image"] = best_launch

            logger.info(
                f"[BestAssetExtractor] best_icon={bool(assets['best_icon'])}, "
                f"best_launch={bool(assets['best_launch_image'])}"
            )
        except Exception as e:
            logger.warning(f"[BestAssetExtractor] 提取失败，回退到内置逻辑: {e}")

        self._best_asset_cache[apk_path] = assets
        
        with self._GLOBAL_ASSET_LOCK:
            self._GLOBAL_ASSET_CACHE[apk_path] = assets
        return assets

    def _is_feature_disabled(self, feature_key: str) -> bool:
        return bool(self.feature_ablation.get(feature_key, False))

    def _build_multimodal_cache_key(self, prompt: str, module: str, function: str, image_paths: List[str]) -> str:
        hasher = hashlib.sha256()
        hasher.update((module or "").encode("utf-8"))
        hasher.update((function or "").encode("utf-8"))
        hasher.update((prompt or "").encode("utf-8"))

        for p in sorted(image_paths):
            hasher.update(p.encode("utf-8"))
            try:
                stat = os.stat(p)
                hasher.update(str(stat.st_size).encode("utf-8"))
                hasher.update(str(int(stat.st_mtime)).encode("utf-8"))
                with open(p, "rb") as f:
                    hasher.update(hashlib.sha256(f.read()).digest())
            except Exception:
                continue

        return hasher.hexdigest()

    def _multimodal_cache_path(self, cache_key: str) -> str:
        return os.path.join(self.multimodal_cache_dir, f"{cache_key}.json")

    def _load_multimodal_cache(self, cache_key: str) -> Optional[str]:
        cache_path = self._multimodal_cache_path(cache_key)
        if not os.path.exists(cache_path):
            return None
        try:
            with open(cache_path, "r", encoding="utf-8") as f:
                payload = json.load(f)
            return payload.get("response", "")
        except Exception as e:
            logger.warning(f"[MultimodalCache] 读取缓存失败: {e}")
            return None

    def _save_multimodal_cache(self, cache_key: str, module: str, function: str,
                               image_paths: List[str], prompt: str, response: str):
        cache_path = self._multimodal_cache_path(cache_key)
        payload = {
            "cache_key": cache_key,
            "module": module,
            "function": function,
            "image_paths": image_paths,
            "prompt_sha256": hashlib.sha256((prompt or "").encode("utf-8")).hexdigest(),
            "response": response,
            "created_at": datetime.now().isoformat(),
        }
        try:
            with open(cache_path, "w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False, indent=2)
        except Exception as e:
            logger.warning(f"[MultimodalCache] 写入缓存失败: {e}")

    def _build_app_identity(self) -> Dict[str, str]:
        return {
            "apk_path": self.current_apk_path or "",
            "apk_name": os.path.basename(self.current_apk_path) if self.current_apk_path else "",
            "app_name": self.current_app_name or "",
            "package_name": self.current_package_name or "",
        }

    def _file_sha256(self, file_path: str) -> str:
        try:
            with open(file_path, "rb") as f:
                return hashlib.sha256(f.read()).hexdigest()
        except Exception:
            return ""

    def _build_image_signatures(self, image_paths: List[str]) -> List[Dict[str, Any]]:
        signatures = []
        for p in image_paths:
            if not p or not os.path.exists(p):
                continue
            try:
                stat = os.stat(p)
                signatures.append({
                    "name": os.path.basename(p),
                    "sha256": self._file_sha256(p),
                    "size": int(stat.st_size),
                })
            except Exception:
                continue
        return signatures

    def _stage_feature_scope(self, module: str, function: str) -> Dict[str, Any]:
        stage_feature_map = {
            "Stage1": ["text", "multimodal", "brand_verification"],
            "Stage2": ["framework_functionality", "encryption_obfuscation"],
            "Stage3": ["encryption_obfuscation"],
            "EvidenceReview": [],
        }
        function_feature_map = {
            "vision_preparse": ["multimodal"],
            "surface_analysis": ["text", "multimodal", "brand_verification"],
            "brand_verification": ["brand_verification"],
            "architecture_analysis": ["framework_functionality", "encryption_obfuscation"],
            "url_analysis": ["encryption_obfuscation"],
            "chain_review": [],
        }

        in_scope = function_feature_map.get(function, stage_feature_map.get(module, []))
        enabled = [f for f in in_scope if not self._is_feature_disabled(f)]
        ablated = [f for f in in_scope if self._is_feature_disabled(f)]
        return {
            "in_scope": in_scope,
            "enabled": enabled,
            "ablated": ablated,
        }

    def _build_request_context(self, module: str, function: str,
                               effective_images: List[str], enable_search: bool) -> Dict[str, Any]:
        feature_ablation = {
            k: bool(v) for k, v in self.feature_ablation.items()
        }
        feature_effective = {
            k: (not bool(v)) for k, v in self.feature_ablation.items()
        }
        module_switch = {
            "stage1_enabled": bool(self.ablation_config.get("stage1", True)),
            "stage2_enabled": bool(self.ablation_config.get("stage2", True)),
            "stage3_enabled": bool(self.ablation_config.get("stage3", True)),
            "evidence_review_enabled": bool(self.ablation_config.get("evidence_review", True)),
        }

        return {
            "stage_module": module,
            "request_function": function,
            "app_identity": self._build_app_identity(),
            "module_ablation": module_switch,
            "feature_ablation": feature_ablation,
            "feature_effective": feature_effective,
            "stage_feature_scope": self._stage_feature_scope(module, function),
            "inputs": {
                "has_image": len(effective_images) > 0,
                "image_count": len(effective_images),
                "enable_search": bool(enable_search),
                "image_signatures": self._build_image_signatures(effective_images),
            },
        }

    def _append_vision_history(self, image_paths: List[str], prompt: str, response: str):
        if not response or response.startswith("ERROR:"):
            return
        try:
            os.makedirs(os.path.dirname(self.vision_history_path), exist_ok=True)
            record = {
                "timestamp": datetime.now().isoformat(),
                "app_identity": self._build_app_identity(),
                "prompt_sha256": hashlib.sha256((prompt or "").encode("utf-8")).hexdigest(),
                "image_signatures": self._build_image_signatures(image_paths),
                "response": response,
            }
            with open(self.vision_history_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=False) + "\n")
        except Exception as e:
            logger.warning(f"[VisionHistory] 写入失败: {e}")

    def _load_vision_from_history(self, image_paths: List[str]) -> Optional[str]:
        current_signatures = self._build_image_signatures(image_paths)
        if not current_signatures:
            return None

        current_pkg = (self.current_package_name or "").strip()
        current_app = (self.current_app_name or "").strip()
        signature_key = json.dumps(current_signatures, ensure_ascii=False, sort_keys=True)

        if not os.path.exists(self.vision_history_path):
            return None

        try:
            with open(self.vision_history_path, "r", encoding="utf-8") as f:
                lines = f.readlines()
            for line in reversed(lines):
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except Exception:
                    continue

                rec_signatures = rec.get("image_signatures", [])
                rec_key = json.dumps(rec_signatures, ensure_ascii=False, sort_keys=True)
                if rec_key != signature_key:
                    continue

                app_identity = rec.get("app_identity", {})
                rec_pkg = (app_identity.get("package_name") or "").strip()
                rec_app = (app_identity.get("app_name") or "").strip()

                if current_pkg and rec_pkg and current_pkg != rec_pkg:
                    continue
                if current_app and rec_app and current_app != rec_app:
                    continue

                return rec.get("response", "")
        except Exception as e:
            logger.warning(f"[VisionHistory] 读取失败: {e}")

        return None

    def _load_from_external_cache(self, package_name: str, target_function: str) -> Optional[str]:
        









        if not self.external_cache_dir or not package_name:
            return None
        
        cache_dir = self.external_cache_dir
        if not os.path.isdir(cache_dir):
            logger.warning(f"[ExternalCache] 目录不存在: {cache_dir}")
            return None
        
        try:
            import glob
            
            pattern = os.path.join(cache_dir, f"fraud_detection_{package_name}_*.json")
            cache_files = sorted(glob.glob(pattern), reverse=True)  
            
            if not cache_files:
                logger.debug(f"[ExternalCache] 未找到包名'{package_name}'的缓存文件")
                return None
            
            
            cache_file = cache_files[0]
            with open(cache_file, "r", encoding="utf-8") as f:
                cache_data = json.load(f)
            
            
            interactions = cache_data.get("LLM完整交互记录", [])
            for record in interactions:
                if record.get("function") == target_function:
                    response = record.get("response", "")
                    if response and not response.startswith("ERROR:"):
                        logger.info(f"[ExternalCache] 命中: {os.path.basename(cache_file)} -> {target_function}")
                        return response
            
            logger.debug(f"[ExternalCache] 文件{os.path.basename(cache_file)}中未找到function={target_function}")
        except Exception as e:
            logger.warning(f"[ExternalCache] 读取失败: {e}")
        
        return None
    
    def _call_llm(self, prompt: str, module: str, function: str, 
                  image_path: str = None, image_paths: list = None,
                  enable_search: bool = False) -> str:
        













        response = ""
        request_start = datetime.now()
        cache_hit = False
        
        
        effective_images = []
        if image_paths:
            effective_images = [p for p in image_paths if p and os.path.exists(p)]
        elif image_path and os.path.exists(image_path):
            effective_images = [image_path]

        request_context = self._build_request_context(
            module=module,
            function=function,
            effective_images=effective_images,
            enable_search=enable_search,
        )

        cache_key = ""
        if self.enable_multimodal_cache and effective_images:
            cache_key = self._build_multimodal_cache_key(prompt, module, function, effective_images)
            cached_response = self._load_multimodal_cache(cache_key)
            if cached_response:
                response = cached_response
                cache_hit = True
                logger.info(f"[MultimodalCache] 命中缓存: {cache_key[:12]}")
                request_context["execution_mode"] = "multimodal_cache_hit"
        
        
        if not cache_hit and self.external_cache_dir:
            ext_pkg = getattr(self, 'current_package_name', '') or ''
            if ext_pkg:
                ext_cached = self._load_from_external_cache(ext_pkg, function)
                if ext_cached:
                    response = ext_cached
                    cache_hit = True
                    request_context["execution_mode"] = "external_cache_hit"
                    logger.info(f"[ExternalCache] 命中外部缓存: {function}")
        
        if not cache_hit:
            try:
                request_context["execution_mode"] = "live_api_call"
                if len(effective_images) > 1:
                    
                    if self.zhipu_client:
                        logger.info(f"[LLM] 使用GLM-4V进行多图分析 ({len(effective_images)}张图片)")
                        response = self.zhipu_client.chat_with_multiple_images(
                            prompt,
                            effective_images,
                            request_context=request_context,
                        )
                    else:
                        logger.info("[LLM] GLM-4V不可用，回退到DashScope单图分析")
                        response = self.dashscope_client.chat_with_image(
                            prompt,
                            effective_images[0],
                            request_context=request_context,
                        )
                elif len(effective_images) == 1:
                    
                    if self.zhipu_client:
                        logger.info("[LLM] 使用GLM-4V进行图像分析")
                        response = self.zhipu_client.chat_with_image(
                            prompt,
                            effective_images[0],
                            request_context=request_context,
                        )
                    else:
                        logger.info("[LLM] GLM-4V不可用，回退到DashScope Qwen-VL")
                        response = self.dashscope_client.chat_with_image(
                            prompt,
                            effective_images[0],
                            request_context=request_context,
                        )
                elif enable_search:
                    
                    logger.info("[LLM] 品牌验证(联网搜索) -> DashScope云端")
                    response = self.dashscope_client.chat_with_search(
                        prompt,
                        request_context=request_context,
                    )
                else:
                    
                    if self.local_llm_client:
                        logger.info("[LLM] 纯文本分析 -> LocalLLM (vLLM Qwen3.5-27B)")
                        response = self.local_llm_client.chat(
                            prompt,
                            request_context=request_context,
                        )
                    else:
                        logger.info("[LLM] 纯文本分析 -> DashScope云端 (本地不可用)")
                        response = self.dashscope_client.chat(
                            prompt,
                            request_context=request_context,
                        )
            except Exception as e:
                logger.error(f"LLM call failed: {e}")
                response = f"ERROR: {str(e)}"

            if self.enable_multimodal_cache and effective_images and response and not response.startswith("ERROR:"):
                self._save_multimodal_cache(cache_key, module, function, effective_images, prompt, response)
        request_end = datetime.now()
        duration_seconds = round((request_end - request_start).total_seconds(), 4)
        
        
        num_images = len(effective_images)
        interaction = {
            "timestamp": request_start.isoformat(),
            "start_timestamp": request_start.isoformat(),
            "end_timestamp": request_end.isoformat(),
            "duration_seconds": duration_seconds,
            "module": module,
            "function": function,
            "prompt": prompt,
            "response": response,
            "has_image": num_images > 0,
            "image_count": num_images,
            "cache_hit": cache_hit,
            "enable_search": enable_search,
            "apk_file_path": self.current_apk_path,
            "apk_file_name": os.path.basename(self.current_apk_path) if self.current_apk_path else "",
            "request_context": request_context,
        }
        self.llm_interactions.append(interaction)
        
        
        img_info = f" ️{num_images}张图片" if num_images > 0 else ""
        cache_info = " ️缓存命中" if cache_hit else ""
        print("\n" + "="*80)
        print(f" [LLM Call #{len(self.llm_interactions)}] {module}.{function}" + 
              (" 联网搜索" if enable_search else "") + img_info + cache_info)
        if self.current_apk_path:
            print(f" APK文件: {os.path.basename(self.current_apk_path)}")
            print(f" APK路径: {self.current_apk_path}")
        print(f" 开始: {request_start.strftime('%Y-%m-%d %H:%M:%S')} | 结束: {request_end.strftime('%Y-%m-%d %H:%M:%S')} | 耗时: {duration_seconds:.2f}s")
        print("-"*40 + " PROMPT " + "-"*40)
        print(prompt[:2000] + "..." if len(prompt) > 2000 else prompt)
        print("-"*40 + " RESPONSE " + "-"*40)
        print(response[:2000] + "..." if len(response) > 2000 else response)
        print("="*80 + "\n")
        
        return response

    def _is_llm_error_response(self, response: str) -> bool:
        
        return isinstance(response, str) and response.strip().startswith("ERROR:")

    def _get_stage_llm_error(self, module: str) -> str:
        







        
        optional_functions = {"vision_preparse", "brand_verification"}
        
        for interaction in reversed(self.llm_interactions):
            if interaction.get("module") != module:
                continue
            func = interaction.get("function", "")
            
            if func in optional_functions:
                continue
            resp = interaction.get("response", "")
            if self._is_llm_error_response(resp):
                return resp
        return ""

    def _mark_request_failed(self, result: FraudDetectionResult, stage_name: str, error_response: str):
        
        result.llm_request_failed = True
        result.llm_request_error = error_response
        result.final_decision = DecisionResult.REQUEST_FAILED
        result.fraud_category = FraudCategory.UNCERTAIN
        result.reasoning_chain.append(f"[请求失败] {stage_name} 调用失败: {error_response[:300]}")
        logger.error(f"[{stage_name}] LLM请求失败，终止本样本分析")

    
    def analyze(self, apk_path: str) -> FraudDetectionResult:
        








        
        self.llm_interactions = []
        self.current_apk_path = apk_path
        self.current_app_name = ""
        self.current_package_name = ""
        
        result = FraudDetectionResult(
            apk_path=apk_path,
            analysis_time=datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        )
        
        logger.info("="*60)
        logger.info(f"开始分析: {os.path.basename(apk_path)}")
        logger.info(f"APK完整路径: {apk_path}")
        logger.info("="*60)
        
        try:
            
            basic_info = self._extract_basic_info(apk_path)
            result.app_name = basic_info.get('app_name', '')
            result.package_name = basic_info.get('package_name', '')
            self.current_app_name = result.app_name
            self.current_package_name = result.package_name
            result.version_name = basic_info.get('version_name', '')
            result.version_code = basic_info.get('version_code', '')
            result.target_sdk = basic_info.get('target_sdk', '')

            logger.info(f"APP名称: {result.app_name}")
            logger.info(f"包名: {result.package_name}")
            logger.info(f"版本: {result.version_name} (code: {result.version_code}), TargetSDK: {result.target_sdk}")

            
            if self.ablation_config.get("stage1", True):
                logger.info("\n" + "="*50)
                logger.info(" 阶段1: 表层特征分析 (包名+Icon+APP名称)")
                logger.info("="*50)

                stage1 = self._execute_stage1(apk_path, result)
                result.stage1_result = stage1
                result.stages_executed = max(result.stages_executed, 1)
                result.reasoning_chain.append(f"[阶段1] {stage1.reasoning}")

                stage1_error = self._get_stage_llm_error("Stage1")
                if stage1_error:
                    self._mark_request_failed(result, "Stage1", stage1_error)
                    result.llm_interactions = self.llm_interactions
                    self._finalize_result(result)
                    return result

                
                if not stage1.should_continue:
                    if stage1.decision == DecisionResult.BENIGN:
                        
                        override_benign = False
                        
                        
                        if getattr(result, 'brand_verified_official', False):
                            logger.info(" 品牌验证已确认官方，跳过UniApp/DCloud安全检测")
                        else:
                            try:
                                with zipfile.ZipFile(apk_path, 'r') as zf:
                                    file_list = zf.namelist()
                                    has_dcloud = any('dcloud' in f.lower() for f in file_list)
                                    has_uniapp_assets = any('assets/apps/' in f and '/www/' in f for f in file_list)
                                    if has_dcloud or has_uniapp_assets:
                                        override_benign = True
                                        logger.warning("️ Stage1判定良性但检测到DCloud/UniApp框架，取消早停，继续Stage2深入分析")

                                    if not override_benign:
                                        long_asset_names = [
                                            f for f in file_list
                                            if f.startswith('assets/') and len(os.path.basename(f)) > 60
                                        ]
                                        if len(long_asset_names) >= 1:
                                            override_benign = True
                                            logger.warning(
                                                f"️ Stage1判定良性但检测到{len(long_asset_names)}个超长乱码资源文件名，取消早停，继续Stage2"
                                            )
                            except Exception as e:
                                logger.debug(f"预检失败(不影响流程): {e}")

                        if not override_benign:
                            logger.info(" 阶段1判定为良性，分析终止")
                            result.final_decision = DecisionResult.BENIGN
                            result.fraud_category = FraudCategory.BENIGN
                        else:
                            stage1.should_continue = True
                            stage1.decision = DecisionResult.NEED_DEEPER
                            result.stage1_result = stage1

                    elif stage1.decision == DecisionResult.SCAM:
                        logger.info("A100 阶段1判定为诈骗，分析终止")
                        result.final_decision = DecisionResult.SCAM

                    if not stage1.should_continue:
                        self._normalize_final_decision(result)
                        result.llm_interactions = self.llm_interactions
                        self._finalize_result(result)
                        return result
            else:
                logger.info("️ 阶段1已按消融配置关闭")

            
            if self.ablation_config.get("stage2", True):
                logger.info("\n" + "="*50)
                logger.info(" 阶段2: 架构与行为分析 (框架+邀请码+线路检测)")
                logger.info("="*50)

                stage2 = self._execute_stage2(apk_path, result)
                result.stage2_result = stage2
                result.stages_executed = max(result.stages_executed, 2)
                result.reasoning_chain.append(f"[阶段2] {stage2.reasoning}")

                stage2_error = self._get_stage_llm_error("Stage2")
                if stage2_error:
                    self._mark_request_failed(result, "Stage2", stage2_error)
                    result.llm_interactions = self.llm_interactions
                    self._finalize_result(result)
                    return result

                if not stage2.should_continue:
                    if stage2.decision == DecisionResult.SCAM:
                        logger.info("A100 阶段2判定为诈骗，分析终止")
                        result.final_decision = DecisionResult.SCAM
                    elif stage2.decision == DecisionResult.BENIGN:
                        logger.info(" 阶段2判定为良性，分析终止")
                        result.final_decision = DecisionResult.BENIGN
                        result.fraud_category = FraudCategory.BENIGN

                    self._normalize_final_decision(result)
                    result.llm_interactions = self.llm_interactions
                    self._finalize_result(result)
                    return result
            else:
                logger.info("️ 阶段2已按消融配置关闭")

            
            if self.ablation_config.get("stage3", True):
                logger.info("\n" + "="*50)
                logger.info(" 阶段3: 深度URL分析 (随机性+解密+语义)")
                logger.info("="*50)

                stage3 = self._execute_stage3(apk_path, result)
                result.stage3_result = stage3
                result.stages_executed = max(result.stages_executed, 3)
                result.reasoning_chain.append(f"[阶段3] {stage3.reasoning}")

                stage3_error = self._get_stage_llm_error("Stage3")
                if stage3_error:
                    self._mark_request_failed(result, "Stage3", stage3_error)
                    result.llm_interactions = self.llm_interactions
                    self._finalize_result(result)
                    return result
            else:
                logger.info("️ 阶段3已按消融配置关闭")

            
            self._make_final_decision(result)
            self._normalize_final_decision(result)

            
            if self.ablation_config.get("evidence_review", True):
                result = self._review_evidence_chain(result)
                self._normalize_final_decision(result)
            else:
                logger.info("️ 证据链审查已按消融配置关闭")

            
            result.llm_interactions = self.llm_interactions
            self._finalize_result(result)

        except Exception as e:
            logger.error(f"分析失败: {e}")
            result.reasoning_chain.append(f"[ERROR] {str(e)}")
            result.final_decision = DecisionResult.SUSPICIOUS
            self._normalize_final_decision(result)
        
        
        result.llm_interactions = self.llm_interactions
        
        return result
    
    def _execute_stage1(self, apk_path: str, result: FraudDetectionResult) -> StageAnalysisResult:
        









        stage_result = StageAnalysisResult(
            stage_name="表层特征分析",
            decision=DecisionResult.NEED_DEEPER,
            reasoning=""
        )

        disable_text = self._is_feature_disabled("text")
        disable_brand_verification = self._is_feature_disabled("brand_verification")
        disable_multimodal = self._is_feature_disabled("multimodal")
        
        
        pkg_name = result.package_name or os.path.basename(apk_path).replace('.apk', '')[:20]
        apk_image_dir = os.path.join("data/images/extracted", pkg_name)
        os.makedirs(apk_image_dir, exist_ok=True)
        
        
        if not disable_multimodal:
            icon_path = self._extract_icon(apk_path, output_base_dir=apk_image_dir)
            
            homepage_paths = self._extract_homepage_images(apk_path, output_base_dir=apk_image_dir)
        else:
            icon_path = ""
            homepage_paths = []
            result.icon_description = "暂未提取（多模态特征消融）"
            stage_result.key_findings.append("多模态特征已消融：Icon与首页截图暂未提取")
        
        
        if icon_path:
            result.icon_path = icon_path
        if homepage_paths:
            result.homepage_paths = homepage_paths

        icon_hidden_note = ""
        if icon_path == self.ICON_HIDDEN_XML_MARKER:
            icon_hidden_note = (
                "\n- **Icon状态**: 资源声明为XML，图标可能被隐藏/动态生成。"
                "  该现象常见于黑产隐藏策略，也可能出现于高安全应用（如银行）。"
            )
            stage_result.key_findings.append("Icon资源为XML，可能存在图标隐藏策略")
        
        
        if hasattr(self, '_cached_apk_size') and self._cached_apk_size:
            apk_size_mb = self._cached_apk_size
        else:
            try:
                apk_size_mb = os.path.getsize(apk_path) / (1024 * 1024)
            except OSError:
                apk_size_mb = 0.0
        
        version_name = getattr(result, 'version_name', '') or ''
        
        
        stage1_prompt = f"""你是一位资深的移动应用安全专家。请综合分析以下APP的表层特征。

##APP基本信息
-*应用名称*: {result.app_name if not disable_text else '暂未提取（文本特征消融）'}
-*包名*: {result.package_name if not disable_text else '暂未提取（文本特征消融）'}
-*版本号*: {(version_name if version_name else '未知') if not disable_text else '暂未提取（结构特征消融）'}
-*APK大小*: {apk_size_mb:.2f} MB。体积判定规则（强制执行）：APK>100MB可视为良性加分项，不得作为风险依据引用；禁止将体积较大写入风险理由或作为需深入分析的判定依据，但体积较小难以与功能对应可作为风险理由
{icon_hidden_note}

##12类诈骗APP功能模式
注意：不是说名称必须包含这些关键词，而是APP的功能/含义与这些类型相关：
{self.SCAM_CATEGORY_PATTERNS}

###1.包名分析
-包名结构是否规范（长度适中且非随机串）？
-包名是否为随机乱码，这是判断是否为诈骗的强信号！包名使用com.android或uni.UNI前缀视为中性

###2.APP名称语义分析
-名称传达的含义是什么？
-功能/含义是否与上述12类诈骗模式相关？
-是否使用无含义的英文缩写作为名称（如HTZQ）以规避关键词审查或者使用不常见的字符乱码？
-是否在正常字符之间使用一些不必要的毫无关联的空格？
-是否在金融机构名称后含不正规补充（如：机构版，xx版，如存在名称则一定是诈骗伪装应用，严禁再验证，图片中则允许出现）

###3.版本号分析
-版本号是否为极低初始版本（如1.0、1.0.0、1.0.1等）或者具体日期（25.06.30等罕见的表述）？此类版本通常意味着APP为新近发布是诈骗APP典型特征，应作为风险信号

###4.如果涉及品牌仅当同时满足以下两点才触发联网验证：涉及知名品牌/机构且功能涉及金融、科技或政府权威背书，其他情况禁止以任何理由输出 联网搜索验证。注意包名是否与APP强对应并不能作为加分项或者减分项，你只需要判定包名是否为随机生成的乱码，诈骗开发者也可在开发时赋予其语义。

##下面综合判断规则最为关键：
-无任何正向风险信号→明确良性
-需深入分析必须在判定理由中明确写出是哪个风险信号触发，不得以无法排除或需核实作为理由，存在明显特征的时候必须判定为明确诈骗，不需下一轮分析。

请基于以上图片预解析结果与APP文本信息进行综合判断，注意：邀请好友得现金、分享得红包之类的表述在正常应用中也可以出现，不应将其作为强指标。"确认收货即提现""购物后返佣""高额返利"等表述在正规电商返利平台（如返利网、高佣联盟等）中也广泛使用，不能单独依据返利/返佣/返现功能词就判定为诈骗，需结合其他开发特征（如随机乱码包名、诱导转账UI、加密混淆等）才能判定为明确诈骗。当诈骗语义背景与任一开发特征同时存在时必须输出为明确诈骗，禁止核实内部。

##输出格式（严格遵守）
【包名特征】: <包名随机性特征/无>
【名称语义】: <分析名称传达的含义和功能定位是否与上述12类情况关联。注意：如出现关联时严禁以未出现收益承诺作为排除风险确认良性的理由！>
强制规则：名称语义分析的输入范围必须同时包含：APP名称 + 图片预解析中提取到的图标文字不得仅分析APP名称字段。
【版本风险】: <有风险（原因：版本号过低如1.x）/无>
【品牌检测】: <不需验证/联网搜索验证-涉及品牌XXX且功能与金融、科技或政府相关/明确仿冒>
【同时包含诈骗语义背景与开发特征】：<是/否>
【综合判断】: <明确良性/明确诈骗/需深入分析>
【判定理由】: <50字以内的核心判断依据 —注意：禁止将高版本号、包名等写入此处作为良性依据，当基于功能语义匹配发现背景与上述12类相关时，禁止以未出现高收益承诺作为明确良性的理由，因为诈骗应用首页或图标并不一定会出现高收益投资等字样。不能说只因为背景属于某一类但无其他特征就直接将其判定为诈骗，若APP结果为需进一步分析且与金融、商城等相关则无论如何启动联网验证功能>
"""

        if disable_text:
            stage1_prompt += "\n【消融说明】文本特征（应用名称/包名）暂未提取，请基于其余证据判断。\n"
        if disable_brand_verification:
            stage1_prompt += "\n【消融说明】品牌验证能力暂未提取，不进行联网品牌复核。\n"
        if disable_multimodal:
            stage1_prompt += "\n【消融说明】多模态特征（Icon+首页截图）暂未提取，本次仅基于文本与结构信息分析。\n"
        
        
        all_images = []
        has_icon = False
        if icon_path and os.path.exists(icon_path):
            all_images.append(icon_path)
            has_icon = True
        if homepage_paths:
            for hp in homepage_paths:
                if os.path.exists(hp):
                    all_images.append(hp)
        
        
        
        
        final_stage1_prompt = stage1_prompt

        if all_images:
            image_desc = "\n## 本次提供的图片说明\n"
            img_idx = 1
            if has_icon:
                image_desc += f"- 第{img_idx}张图片：应用图标(Icon)\n"
                img_idx += 1
            num_homepage = len(all_images) - (1 if has_icon else 0)
            for i in range(num_homepage):
                image_desc += f"- 第{img_idx}张图片：首页/启动页截图{i+1}\n"
                img_idx += 1

            vision_prompt = f"""你是一位移动应用视觉内容分析助手。这是在APP文件中提取到的图标首页等内容。
请仅根据提供的图片做客观描述，不做诈骗定性判断。

### 4. 图标分析（如果提供了图标图片）
请仔细观察这个移动应用的图标，并描述以下内容：
- 图标的主要视觉元素是什么？（颜色、形状、图案、文字等）
- 图标传达了什么样的主题或意图？（金融、政务、社交、工具等）
- 图标的设计风格如何？是否与金融相关或者盈利、科技政策相关
- 图标是否有模仿知名品牌或官方机构的迹象？
- 是否有获利诱导暗示（投资、理财、返利、官方等）或包含特定格式？
请客观描述所见内容，不需要判断是否为诈骗应用。

### 5. 首页/启动页分析（如果提供了截图）
请仔细观察应用的首页或启动页截图，描述以下内容：
- 首页展示的核心业务是什么？若为空白则说明首页并不能提供线索
- 是否展示了收益数据、投资回报、佣金返利等盈利相关内容？
- 整体界面风格如何？是简洁专业还是粗制滥造？
- 是否在模仿正规金融/政务APP的设计风格？
请客观描述所见内容。

{image_desc}

输出格式（严格遵守）：
【图标分析】: <图标视觉元素、文字、主题、是否疑似品牌风格>
【首页分析】: <首页/启动页核心内容、关键文字/数字/图表、业务展示要点>
"""

            
            vision_response = None
            if self.external_cache_dir:
                ext_pkg = getattr(self, 'current_package_name', '') or ''
                if ext_pkg:
                    vision_response = self._load_from_external_cache(ext_pkg, "vision_preparse")
                    if vision_response:
                        logger.info("[Stage1] 视觉预解析命中外部缓存，跳过视觉请求")
                        stage_result.key_findings.append("视觉预解析复用外部缓存结果")
            
            
            if not vision_response:
                vision_response = self._load_vision_from_history(all_images)
            if vision_response and "视觉预解析复用外部缓存结果" not in stage_result.key_findings:
                logger.info("[Stage1] 命中历史视觉预解析记录，跳过重复视觉请求")
                stage_result.key_findings.append("视觉预解析复用历史结果（按图像签名匹配）")
                now_ts = datetime.now().isoformat()
                history_context = self._build_request_context(
                    module="Stage1",
                    function="vision_preparse",
                    effective_images=all_images,
                    enable_search=False,
                )
                history_context["execution_mode"] = "history_reuse"
                self.llm_interactions.append({
                    "timestamp": now_ts,
                    "start_timestamp": now_ts,
                    "end_timestamp": now_ts,
                    "duration_seconds": 0.0,
                    "module": "Stage1",
                    "function": "vision_preparse",
                    "prompt": vision_prompt,
                    "response": vision_response,
                    "has_image": True,
                    "image_count": len(all_images),
                    "cache_hit": True,
                    "enable_search": False,
                    "apk_file_path": self.current_apk_path,
                    "apk_file_name": os.path.basename(self.current_apk_path) if self.current_apk_path else "",
                    "request_context": history_context,
                })
            else:
                logger.info(
                    f"[Stage1] 发送 {len(all_images)} 张图片给GLM做视觉预解析 "
                    f"(icon: {has_icon}, homepage: {len(all_images) - (1 if has_icon else 0)}张)"
                )
                vision_response = self._call_llm(
                    vision_prompt,
                    "Stage1",
                    "vision_preparse",
                    image_paths=all_images
                )
                self._append_vision_history(all_images, vision_prompt, vision_response)

            parsed_icon = self._extract_field(vision_response, "图标分析")
            parsed_homepage = self._extract_field(vision_response, "首页分析")
            if not parsed_icon:
                parsed_icon = "未提取到图标分析"
            if not parsed_homepage:
                parsed_homepage = "无首页截图"

            final_stage1_prompt = (
                stage1_prompt
                + "\n\n##图片预解析结果（由视觉模型提供）\n"
                + f"【图标分析】: {parsed_icon}\n"
                + f"【首页分析】: {parsed_homepage}\n"
            )

        
        if not all_images and hasattr(self, '_cached_vision_response') and self._cached_vision_response:
            cached_vr = self._cached_vision_response
            parsed_icon = self._extract_field(cached_vr, "图标分析") or ""
            parsed_homepage = self._extract_field(cached_vr, "首页分析") or ""
            if parsed_icon or parsed_homepage:
                final_stage1_prompt = (
                    stage1_prompt
                    + "\n\n##图片预解析结果（由视觉模型提供）\n"
                    + f"【图标分析】: {parsed_icon or '未提取到图标分析'}\n"
                    + f"【首页分析】: {parsed_homepage or '无首页截图'}\n"
                )
                logger.info("[Stage1] 使用注入的视觉缓存结果（无需图片文件）")

        stage_result.raw_llm_prompt = final_stage1_prompt
        llm_response = self._call_llm(final_stage1_prompt, "Stage1", "surface_analysis")
        
        stage_result.raw_llm_response = llm_response
        result.icon_description = self._extract_field(llm_response, "图标分析")
        
        
        stage_result = self._parse_stage1_response(llm_response, stage_result, result)
        
        
        brand_detection = self._extract_field(llm_response, "品牌检测")
        comprehensive_judgment = self._extract_field(llm_response, "综合判断")
        if not disable_brand_verification:
            should_verify, brand_hint = self._should_trigger_brand_verification(result.app_name, brand_detection)
            
            if not should_verify and comprehensive_judgment and "需深入分析" in comprehensive_judgment:
                
                brand_hint = result.app_name
                should_verify = True
                logger.info(f"[Stage1] LLM判定需深入分析 → 启动联网品牌验证: {result.app_name}")
            if should_verify:
                stage_result = self._verify_brand_with_search(result, stage_result, brand_detection, brand_hint=brand_hint)
            elif brand_detection:
                logger.info(f"[Stage1] 品牌检测未达到联网验证阈值，跳过验证: {brand_detection[:120]}")
        
        return stage_result

    def _normalize_brand_text(self, text: str) -> str:
        
        return re.sub(r"\s+", "", text or "")

    def _extract_brand_from_app_name(self, app_name: str) -> str:
        
        name = self._normalize_brand_text(app_name)
        if not name:
            return ""

        for brand in sorted(self.KNOWN_BRANDS, key=len, reverse=True):
            if brand and brand in name:
                return brand
        return ""

    def _extract_positive_brand_from_detection(self, brand_detection: str) -> str:
        




        text = self._normalize_brand_text(brand_detection)
        if not text:
            return ""

        for brand in sorted(self.KNOWN_BRANDS, key=len, reverse=True):
            escaped = re.escape(brand)

            negative_hit = (
                re.search(rf"(?:未|不|无|非|并非|没有|未见|未发现).{{0,8}}(?:涉及|关联|品牌|仿冒|冒充|冒用|盗用|假冒|山寨)?.{{0,8}}{escaped}", text)
                or re.search(rf"{escaped}.{{0,8}}(?:无关|不相关|未仿冒|未冒充|非仿冒)", text)
            )
            if negative_hit:
                continue

            positive_hit = (
                re.search(rf"(?:涉及品牌|涉及|关联|仿冒|冒充|冒用|盗用|假冒|山寨|碰瓷).{{0,8}}{escaped}", text)
                or re.search(rf"{escaped}.{{0,8}}(?:仿冒|冒充|冒用|盗用|假冒|山寨|非官方|碰瓷)", text)
            )
            if positive_hit:
                return brand

        return ""

    def _should_trigger_brand_verification(self, app_name: str, brand_detection: str) -> Tuple[bool, str]:
        







        text = self._normalize_brand_text(brand_detection)
        if not text:
            return False, ""

        explicit_negative_tokens = [
            "无品牌关联", "未涉及品牌", "不涉及品牌", "未发现品牌", "无仿冒", "未仿冒", "未模仿", "无明显模仿", "未见仿冒",
            "不需验证",
        ]
        has_explicit_negative = any(tok in text for tok in explicit_negative_tokens)

        
        search_verify_match = re.search(r'联网搜索验证.*?涉及品牌[：:\s]*([^\s且，,]+)', text)
        if search_verify_match:
            return True, search_verify_match.group(1)

        brand_from_detection = self._extract_positive_brand_from_detection(brand_detection)
        if brand_from_detection:
            return True, brand_from_detection

        if has_explicit_negative:
            return False, ""

        app_brand = self._extract_brand_from_app_name(app_name)
        risk_keywords = ["仿冒", "冒充", "冒用", "盗用", "假冒", "山寨", "碰瓷"]
        if app_brand and any(k in text for k in risk_keywords):
            return True, app_brand

        return False, ""

    def _verify_brand_with_search(self, result: FraudDetectionResult, 
                                   stage_result: StageAnalysisResult,
                                   brand_detection: str,
                                   brand_hint: str = "") -> StageAnalysisResult:
        


        logger.info(" 检测到品牌关联，启动联网搜索验证...")
        
        app_name = (result.app_name or "").strip()
        brand_name = (brand_hint or "").strip()

        if not brand_name:
            brand_name = self._extract_positive_brand_from_detection(brand_detection)
        if not brand_name:
            brand_name = self._extract_brand_from_app_name(app_name)
        
        if not brand_name:
            logger.info("未能从品牌检测结果中提取到明确的品牌名，跳过联网验证")
            return stage_result

        search_keyword = app_name or brand_name
        
        
        apk_size_mb = os.path.getsize(result.apk_path) / (1024 * 1024)
        version_name = getattr(result, 'version_name', '') or '未知'
        
        verify_prompt = f"""请帮我验证这个APP是否为官方正版应用：

待验证APP信息：
- 应用名称: {result.app_name}
- 包名: {result.package_name or '未知'}
- 版本号: {version_name}
- APK大小: {apk_size_mb:.2f} MB
- 可能相关的品牌线索: {brand_name}

请联网搜索并核验以下信息（先检索APP名称，再核验品牌归属）：
1. 当前的APP是否为真实存在的对应企业推出的APP？
2. 待验证APP的包名、APK大小、版本号形式与目前流行的主要官方信息是否一致？注意其可能是历史版本 除了1.0.0 或者2.0.0这种需要警惕 能够搜索到版本信息和当前APP是否一致的样本？信息细节与之是否一致
3. 这个APP是官方推出的APP，还是同名但内容不同的仿冒APP？

输出格式：
【官方包名】: <搜索到的官方包名>
【官方APP大小】: <正常大小范围>
【包名匹配】: <匹配/不匹配>
【仿冒判定】: <是仿冒APP/是官方APP/无法确定>
【判定依据】: <简要说明>
"""
        
        verify_response = self._call_llm(
            verify_prompt, "Stage1", "brand_verification", enable_search=True
        )
        
        
        is_fake = self._extract_field(verify_response, "仿冒判定")
        target_name = app_name or brand_name
        
        if "仿冒" in is_fake:
            stage_result.decision = DecisionResult.SCAM
            stage_result.should_continue = False
            stage_result.reasoning = f"经联网搜索验证，{target_name}与官方信息不一致，判定为仿冒风险APP"
            stage_result.key_findings.append(f"联网验证: {target_name} 确认存在仿冒风险（品牌线索: {brand_name}）")
            result.fraud_category = FraudCategory.UNCERTAIN  
        elif "官方" in is_fake:
            stage_result.decision = DecisionResult.BENIGN
            stage_result.should_continue = False
            stage_result.reasoning = f"经联网搜索验证，{target_name}与官方信息一致"
            
            result.brand_verified_official = True
        elif "无法确定" in is_fake:
            
            
            stage_result.decision = DecisionResult.NEED_DEEPER
            stage_result.should_continue = True
            stage_result.key_findings.append(f"联网验证: {target_name} 无法确定 → 降级为需深入分析，继续执行Stage2/3")
            
            result.brand_verification_attempted_uncertain = True
            logger.info(f"[BrandVerify] 无法确定 → 决策降级为NEED_DEEPER，继续Stage2/3分析")
        elif not is_fake:
            
            logger.warning(f"[BrandVerify] 验证结果为空，跳过，继续后续分析")
            stage_result.should_continue = True  
        
        return stage_result
    
    def _parse_stage1_response(self, response: str, stage_result: StageAnalysisResult,
                               result: FraudDetectionResult) -> StageAnalysisResult:
        
        if self._is_llm_error_response(response):
            stage_result.reasoning = f"阶段1请求失败: {response[:300]}"
            stage_result.decision = DecisionResult.NEED_DEEPER
            stage_result.should_continue = False
            return stage_result

        
        package_analysis = self._extract_field(response, "包名特征") or self._extract_field(response, "包名分析")
        name_semantic = self._extract_field(response, "名称语义")
        brand_detection = self._extract_field(response, "品牌检测")
        version_risk = self._extract_field(response, "版本风险")
        scam_semantic_dev = self._extract_field(response, "同时包含诈骗语义背景与开发特征")
        icon_analysis = self._extract_field(response, "图标分析")
        homepage_analysis = self._extract_field(response, "首页分析")
        comprehensive = self._extract_field(response, "综合判断")
        fraud_type = self._extract_field(response, "诈骗类型")
        reasoning = self._extract_field(response, "判定理由")
        
        stage_result.reasoning = reasoning
        
        
        if package_analysis:
            stage_result.key_findings.append(f"包名: {package_analysis}")
        if name_semantic:
            stage_result.key_findings.append(f"名称语义: {name_semantic}")
        if version_risk and "有风险" in version_risk:
            stage_result.key_findings.append(f"版本风险: {version_risk}")
        if scam_semantic_dev and "是" in scam_semantic_dev:
            stage_result.key_findings.append(f"诈骗语义+开发特征: {scam_semantic_dev}")
        if icon_analysis:
            stage_result.key_findings.append(f"图标: {icon_analysis}")
        if homepage_analysis and homepage_analysis != "无首页截图":
            stage_result.key_findings.append(f"首页: {homepage_analysis}")
        if brand_detection and "不需验证" not in brand_detection and "无品牌关联" not in brand_detection:
            stage_result.key_findings.append(f"品牌检测: {brand_detection}")
        
        
        if comprehensive:
            
            comprehensive_clean = comprehensive.strip().replace('**', '').replace('*', '').strip()
            
            
            first_line = comprehensive_clean.split('\n')[0].strip()
            
            
            if "明确良性" in first_line:
                stage_result.decision = DecisionResult.BENIGN
                stage_result.should_continue = False  
                logger.info(" Stage1判定: 明确良性 - 可早停")
            elif "明确诈骗" in first_line:
                stage_result.decision = DecisionResult.SCAM
                stage_result.should_continue = False  
                logger.info(" Stage1判定: 明确诈骗 - 可早停")
            
            elif "需深入分析" in first_line or "需进一步分析" in first_line or "进一步分析" in first_line:
                stage_result.decision = DecisionResult.NEED_DEEPER
                stage_result.should_continue = True
                logger.info("️ Stage1判定: 需深入分析 - 继续Stage2")
            elif "疑似诈骗" in first_line or "可疑" in first_line:
                stage_result.decision = DecisionResult.SUSPICIOUS
                stage_result.should_continue = True  
                logger.info("️ Stage1判定: 疑似诈骗 - 继续Stage2深入分析")
            elif "诈骗" in first_line:
                
                stage_result.decision = DecisionResult.SUSPICIOUS
                stage_result.should_continue = True
                logger.info("️ Stage1判定: 诈骗迹象 - 继续Stage2确认")
            elif "良性" in first_line:
                
                stage_result.decision = DecisionResult.BENIGN
                stage_result.should_continue = True
                logger.info(" Stage1判定: 良性倾向 - 继续Stage2验证")
            else:
                stage_result.decision = DecisionResult.NEED_DEEPER
                stage_result.should_continue = True
                logger.info(" Stage1判定: 不确定 - 继续Stage2")
        else:
            
            response_text = (response or "").replace('**', '').replace('*', '').strip()
            if "明确良性" in response_text:
                stage_result.decision = DecisionResult.BENIGN
                stage_result.should_continue = False
                logger.info(" Stage1判定(兜底): 明确良性 - 可早停")
            elif "明确诈骗" in response_text:
                stage_result.decision = DecisionResult.SCAM
                stage_result.should_continue = False
                logger.info(" Stage1判定(兜底): 明确诈骗 - 可早停")
            elif "疑似诈骗" in response_text or "可疑" in response_text or "诈骗" in response_text:
                stage_result.decision = DecisionResult.SUSPICIOUS
                stage_result.should_continue = True
                logger.info("️ Stage1判定(兜底): 可疑/诈骗迹象 - 继续Stage2")
            elif "需深入分析" in response_text or "需进一步分析" in response_text or "进一步分析" in response_text:
                stage_result.decision = DecisionResult.NEED_DEEPER
                stage_result.should_continue = True
                logger.info("️ Stage1判定(兜底): 需深入分析 - 继续Stage2")
            elif "良性" in response_text:
                stage_result.decision = DecisionResult.BENIGN
                stage_result.should_continue = True
                logger.info(" Stage1判定(兜底): 良性倾向 - 继续Stage2验证")
            else:
                stage_result.decision = DecisionResult.NEED_DEEPER
                stage_result.should_continue = True
                logger.info(" Stage1判定(兜底): 无明确结论 - 继续Stage2")

        
        if not stage_result.reasoning:
            fallback_parts = []
            if comprehensive:
                fallback_parts.append(f"综合判断: {comprehensive}")
            if package_analysis:
                fallback_parts.append(f"包名: {package_analysis}")
            if name_semantic:
                fallback_parts.append(f"名称语义: {name_semantic}")
            if icon_analysis:
                fallback_parts.append(f"图标: {icon_analysis}")
            if homepage_analysis and homepage_analysis != "无首页截图":
                fallback_parts.append(f"首页: {homepage_analysis}")
            if brand_detection and brand_detection != "无品牌关联":
                fallback_parts.append(f"品牌检测: {brand_detection}")

            if fallback_parts:
                stage_result.reasoning = "；".join(fallback_parts)
            else:
                stage_result.reasoning = "阶段1未获取到有效判定理由，保留为需深入分析。"
        
        return stage_result
    
    def _execute_stage2(self, apk_path: str, result: FraudDetectionResult) -> StageAnalysisResult:
        










        stage_result = StageAnalysisResult(
            stage_name="架构与行为分析",
            decision=DecisionResult.NEED_DEEPER,
            reasoning=""
        )

        disable_framework = self._is_feature_disabled("framework_functionality")
        disable_encryption = self._is_feature_disabled("encryption_obfuscation")
        
        
        if disable_framework:
            framework_info = {
                'framework': '暂未提取（框架功能消融）',
                'details': '暂未提取（框架功能消融）',
                'encrypted_assets': False,
                'encrypted_assets_details': '',
                'scam_family_match': None,
            }
            result.detected_framework = '暂未提取（框架功能消融）'
        else:
            framework_info = self._detect_framework(apk_path, package_name=result.package_name)
            result.detected_framework = framework_info.get('framework', 'Unknown')
        
        
        if disable_framework:
            suspicious_strings = ["[消融] 框架与功能特征暂未提取"]
        else:
            suspicious_strings = self._extract_suspicious_strings(apk_path)
        result.suspicious_strings = suspicious_strings
        
        
        if disable_encryption:
            decryption_results = {
                'encrypted_found': False,
                'decrypted_urls': [],
                'method': '',
                'details': '暂未提取（加密混淆特征消融）'
            }
        else:
            decryption_results = self._pre_decrypt_configs(apk_path)
        
        result.decryption_results = decryption_results
        
        
        encrypted_assets_warning = ""
        if (not disable_encryption) and framework_info.get('encrypted_assets'):
            encrypted_assets_warning = f"""
## A100 检测到加密/乱码前端文件（极强诈骗特征）
{framework_info.get('encrypted_assets_details', '')}

**重要**: 正常APP的前端资源文件(html/js/css/图片)使用明文可读的文件名。
大量使用乱码、不可打印字符、超长随机字符串作为文件名，是诈骗APP隐藏其前端代码的常见手段。
此特征存在即高度可疑，应判定为诈骗或需要高度警惕。
"""
        
        
        encryption_detection = ""
        if disable_encryption:
            encryption_detection = """
##  加密配置检测
暂未提取（加密混淆特征消融）
"""
        elif decryption_results.get('encrypted_found'):
            if decryption_results.get('decrypted_urls'):
                encryption_detection = f"""
##  检测到加密配置文件
- 解密方法: {decryption_results.get('method', '未知')}
- 成功解密并提取到 {len(decryption_results.get('decrypted_urls', []))} 个隐藏URL
**说明**: 使用加密隐藏配置是诈骗APP的常见手段，具体URL将在阶段3分析。
"""
            else:
                encryption_detection = """
##  检测到加密配置文件（解密失败）
检测到加密配置文件，但自动解密未成功。
**说明**: 使用自定义加密的配置文件是诈骗APP隐藏C2服务器地址的常用技术。
"""
        
        
        scam_family_warning = ""
        if framework_info.get('scam_family_match'):
            fm = framework_info['scam_family_match']
            scam_family_warning = f"""
## ️ 诈骗APP家族指纹匹配
- **入口Activity**: {fm.get('matched_activity', 'N/A')}
- **指纹描述**: {fm['description']}
- **版本号**: {fm.get('version_name', '未知')}
- **TargetSDK**: {fm.get('target_sdk', '未知')}

**重要说明**: 此APP的入口Activity匹配了已知诈骗APP家族的开发指纹。
但匹配并不代表一定是诈骗，需要结合其他特征（邀请码、线路检测、URL等）综合判断。
良性APP也可能使用相同的开发框架，特别是通用模板类框架。
"""
        
        
        version_info = ""
        if hasattr(result, 'version_name') and result.version_name:
            version_info = f"\n- **版本号**: {result.version_name}"
        if hasattr(result, 'target_sdk') and result.target_sdk:
            version_info += f"\n- **TargetSDK**: {result.target_sdk}"
        
        if framework_info.get('version_name') and not (hasattr(result, 'version_name') and result.version_name):
            version_info = f"\n- **版本号**: {framework_info['version_name']}"
        
        tech_result = (
            "### 检测到的开发框架\n"
            f"{framework_info.get('details', '未检测到特定框架')}\n"
            f"{scam_family_warning}"
            f"{encrypted_assets_warning}"
            f"{encryption_detection}"
        )
        string_sample = chr(10).join(suspicious_strings[:50]) if suspicious_strings else '未发现相关字符串'

        stage2_prompt = f"""你是移动应用安全专家，对APP进行技术层面的二次核查。

## 核心分析原则
- 开发框架为强特征可直接判定，其余单一特征无论多可疑均不得单独定性
- 本阶段结论必须以技术检测结果为主要依据，阶段1结论作背景参考，不得直接继承其定性词汇（如"疑似""高风险"）
- **若某项特征在技术检测中未发现，必须输出"无"，不得根据阶段1描述进行推断或补充**
- **禁止对未检测到的特征添加主观推测（如"疑似""可能存在"）**

##下面特征虽与黑产关联，但是正常应用偶尔也会使用
- 使用 UniApp框架（日常类应用），故不作为强判定特征只作为参考
- 存在配置文件加密或代码混淆（银行类应用）
- 包含邀请码机制或使用CDN线路切换

## APP信息
- **名称**: {result.app_name}
- **包名**: {result.package_name or '未知'}{version_info}
- **前一阶段分析结论**: {result.stage1_result.reasoning if result.stage1_result else 'N/A'}

## 技术检测结果
{tech_result}
**字符串样本**: {string_sample}

## 综合判断规则
如无明显特征不可定为良性。原则是否定式判定，如存在至少1个技术层面正向风险信号或前一阶段分析风险明显 → 需进一步分析或明确诈骗，如有强恶意特征则判定为恶意，否则客观描述当前特征后进入下一阶段，可以有良性的描述但是判定为良性

## 输出格式（严格遵守）
【框架风险】: <低/中/高>，<说明依据，若未检测到框架特征则直接说明，如检测到不常见的小众框架直接确定为诈骗APP>
【邀请码机制及线路检测】: <有/无>，<有则说明技术层面检测依据及业务合理性；无则仅输出"无">
【前端加密】: <有/无>，<有则说明加密程度及合理性；无则仅输出"无">
【综合判断】: <明确诈骗/需进一步分析>
【判定理由】: <说明判定所依据的具体技术信号，无信号则说明技术层面清晰>"""

        if disable_framework:
            stage2_prompt += "\n【消融说明】框架与功能特征暂未提取，请基于其余证据判断。\n"
        if disable_encryption:
            stage2_prompt += "\n【消融说明】加密与混淆特征暂未提取。\n"
        
        stage_result.raw_llm_prompt = stage2_prompt
        llm_response = self._call_llm(stage2_prompt, "Stage2", "architecture_analysis")
        stage_result.raw_llm_response = llm_response
        
        
        stage_result = self._parse_stage2_response(llm_response, stage_result, result)
        
        return stage_result
    
    def _pre_decrypt_configs(self, apk_path: str) -> Dict:
        









        result = {
            'encrypted_found': False,
            'decrypted_urls': [],
            'method': '',
            'details': '',
            'encrypted_files': []
        }
        
        try:
            with zipfile.ZipFile(apk_path, 'r') as zf:
                
                
                def is_config_file(filename):
                    
                    
                    if not filename.startswith('assets/'):
                        return False
                    
                    name_lower = filename.lower()
                    base_name = os.path.basename(name_lower)

                    
                    if not name_lower.endswith(('.json', '.js', '.dat', '.enc', '.conf', '.properties', '.txt', '.xml')):
                        return False
                    
                    
                    if 'config' in name_lower:
                        return True

                    
                    if name_lower.endswith('.js'):
                        config_js_keywords = (
                            'config', 'setting', 'settings', 'env', 'domain',
                            'host', 'api', 'line', 'route', 'server', 'endpoint'
                        )
                        if any(k in base_name for k in config_js_keywords):
                            return True
                        return False
                    
                    
                    config_dirs = ['assets/apps/', 'assets/data/', 'assets/www/', 'assets/source/']
                    config_like_ext = ('.json', '.dat', '.enc', '.conf', '.properties')
                    if any(name_lower.startswith(d) for d in config_dirs) and name_lower.endswith(config_like_ext):
                        return True

                    
                    common_config_names = {
                        'settings.json', 'setting.json', 'env.json', 'manifest.json',
                        'app.json', 'params.json', 'domain.json', 'host.json'
                    }
                    if base_name in common_config_names:
                        return True
                    
                    return False

                
                for file_info in zf.filelist:
                    name = file_info.filename
                    
                    
                    if not is_config_file(name):
                        continue
                    
                    try:
                        content_bytes = zf.read(name)
                        try:
                            content = content_bytes.decode('utf-8')
                        except:
                            content = content_bytes.decode('latin-1', errors='ignore')
                        
                        content_stripped = content.strip()
                        name_lower = name.lower()
                        
                        
                        if self._looks_encrypted(content_stripped):
                            
                            strong_config_encrypted = (
                                len(content_stripped) >= 200
                                and (
                                    'config' in name_lower
                                    or os.path.basename(name_lower) in {'dconfig.json', 'config.json', 'app_config.xml'}
                                    or name_lower.startswith('assets/source/')
                                )
                            )
                            if strong_config_encrypted and name not in result['encrypted_files']:
                                result['encrypted_files'].append(name)

                            
                            decrypt_result = self.config_decryptor.decrypt(content_stripped, name)
                            
                            if decrypt_result.success and decrypt_result.method != 'plaintext':
                                
                                new_urls = []
                                for url in decrypt_result.extracted_urls:
                                    if url not in result['decrypted_urls']:
                                        result['decrypted_urls'].append(url)
                                        new_urls.append(url)

                                if decrypt_result.decrypted_content:
                                    url_pattern = re.compile(r'https?://[^\s"\'<>]+')
                                    urls = url_pattern.findall(decrypt_result.decrypted_content)
                                    for url in urls:
                                        if url not in result['decrypted_urls']:
                                            result['decrypted_urls'].append(url)
                                            new_urls.append(url)

                                if new_urls:
                                    result['method'] = decrypt_result.method
                                    for url in new_urls:
                                        logger.info(f"[Stage2] 代码解密提取URL: {url} (方法: {decrypt_result.method})")
                            
                            
                            if not result['decrypted_urls'] and ('config.json' in name.lower() or 'dconfig.json' in name.lower()):
                                try:
                                    custom_result = self.rc4jwt_decryptor.decrypt(content_stripped)
                                    if custom_result and isinstance(custom_result, dict):
                                        result['method'] = 'RC4+JWT (自定义)'
                                        
                                        
                                        
                                        def extract_urls_from_dict(d, urls_set):
                                            if isinstance(d, dict):
                                                for k, v in d.items():
                                                    if isinstance(v, str) and ('://' in v or 'http' in v):
                                                        
                                                        url_pattern = re.compile(r'https?://[^\s"\'<>]+')
                                                        found_urls = url_pattern.findall(v)
                                                        urls_set.update(found_urls)
                                                    elif isinstance(v, (dict, list)):
                                                        extract_urls_from_dict(v, urls_set)
                                            elif isinstance(d, list):
                                                for item in d:
                                                    extract_urls_from_dict(item, urls_set)
                                        
                                        urls_set = set()
                                        extract_urls_from_dict(custom_result, urls_set)
                                        
                                        for url in urls_set:
                                            if url not in result['decrypted_urls']:
                                                result['decrypted_urls'].append(url)
                                                logger.info(f"[Stage2] 自定义解密提取URL: {url} (方法: RC4+JWT)")
                                        
                                        if urls_set:
                                            result['details'] = f"使用APK逆向提取的解密代码成功解密 {name}"
                                
                                except Exception as e:
                                    logger.debug(f"自定义解密失败 ({name}): {e}")
                            
                            
                            if not result['decrypted_urls']:
                                decoded = self._try_base64_urlsafe_decode(content_stripped)
                                if decoded:
                                    url_pattern = re.compile(r'https?://[^\s"\'<>]+')
                                    urls = url_pattern.findall(decoded)
                                    found_url = False
                                    for url in urls:
                                        if url not in result['decrypted_urls']:
                                            result['decrypted_urls'].append(url)
                                            found_url = True
                                    if found_url:
                                        result['method'] = 'Base64 URL Safe'
                                            
                    except Exception:
                        continue

                
                if result['decrypted_urls']:
                    result['encrypted_found'] = True
                elif result['encrypted_files']:
                    result['encrypted_found'] = True
                    if not result['method']:
                        result['method'] = 'Encrypted config (undecoded)'
                    sample_files = result['encrypted_files'][:3]
                    result['details'] = f"检测到配置密文文件 {len(result['encrypted_files'])} 个: {', '.join(sample_files)}"
                else:
                    result['encrypted_found'] = False
                        
        except Exception as e:
            logger.warning(f"Pre-decrypt configs failed: {e}")

        
        return result
    
    def _try_base64_urlsafe_decode(self, content: str) -> Optional[str]:
        
        try:
            import base64
            
            content_std = content.replace('-', '+').replace('_', '/')
            
            padding = 4 - len(content_std) % 4
            if padding != 4:
                content_std += '=' * padding
            
            decoded = base64.b64decode(content_std)
            
            try:
                text = decoded.decode('utf-8')
            except:
                text = decoded.decode('latin-1', errors='ignore')
            
            
            printable_ratio = sum(1 for c in text if c.isprintable() or c.isspace()) / len(text) if text else 0
            
            if printable_ratio > 0.7:
                return text
        except:
            pass
        
        return None
    
    def _parse_stage2_response(self, response: str, stage_result: StageAnalysisResult,
                               result: FraudDetectionResult) -> StageAnalysisResult:
        
        if self._is_llm_error_response(response):
            stage_result.reasoning = f"阶段2请求失败: {response[:300]}"
            stage_result.decision = DecisionResult.NEED_DEEPER
            stage_result.should_continue = False
            return stage_result
        
        framework_risk = self._extract_field(response, "框架风险")
        invite_code = self._extract_field(response, "邀请码机制")
        if not invite_code:
            invite_code = self._extract_field(response, "邀请码机制及线路检测")
        line_detection = self._extract_field(response, "线路检测")
        if not line_detection and invite_code and any(k in invite_code for k in ["线路", "切换", "CDN"]):
            line_detection = invite_code
        fund_feature = self._extract_field(response, "资金功能")
        comprehensive = self._extract_field(response, "综合判断")
        reasoning = self._extract_field(response, "判定理由")
        
        stage_result.reasoning = reasoning
        
        
        if framework_risk:
            stage_result.key_findings.append(f"框架: {framework_risk[:80]}")
        if invite_code and "有" in invite_code:
            stage_result.key_findings.append(f"邀请码: {invite_code[:80]}")
        if line_detection and "有" in line_detection:
            stage_result.key_findings.append(f"线路检测: {line_detection[:80]}")
        if fund_feature and "有" in fund_feature:
            stage_result.key_findings.append(f"资金功能: {fund_feature[:80]}")
        
        
        if comprehensive:
            
            comprehensive_clean = comprehensive.strip().replace('**', '').replace('*', '').strip()
            
            
            first_line = comprehensive_clean.split('\n')[0].strip()
            
            if "明确诈骗" in first_line:
                stage_result.decision = DecisionResult.SCAM
                stage_result.should_continue = False
            elif "明确良性" in first_line:
                stage_result.decision = DecisionResult.BENIGN
                stage_result.should_continue = False
            elif "需进一步分析" in first_line or "进一步分析" in first_line or "深入分析" in first_line:
                stage_result.decision = DecisionResult.NEED_DEEPER
                stage_result.should_continue = True
            elif "良性" in first_line:
                stage_result.decision = DecisionResult.BENIGN
                stage_result.should_continue = False
            elif "诈骗" in first_line and "未发现" not in first_line and "不属于" not in first_line:
                stage_result.decision = DecisionResult.SCAM
                stage_result.should_continue = False
            else:
                stage_result.decision = DecisionResult.NEED_DEEPER
                stage_result.should_continue = True
        else:
            stage_result.decision = DecisionResult.NEED_DEEPER
            stage_result.should_continue = True
        
        return stage_result
    
    def _execute_stage3(self, apk_path: str, result: FraudDetectionResult) -> StageAnalysisResult:
        








        stage_result = StageAnalysisResult(
            stage_name="深度URL分析",
            decision=DecisionResult.NEED_DEEPER,
            reasoning=""
        )
        
        
        urls_info = self._extract_all_urls_for_stage3(apk_path, result.decryption_results)
        result.extracted_urls = urls_info.get('all_urls', [])
        
        
        url_list = urls_info.get('all_urls', [])
        url_count = urls_info.get('url_count', 0)
        decrypted_count = len(urls_info.get('decrypted_urls', []))
        regex_count = len(urls_info.get('regex_urls', []))
        ip_geo_results = self._check_ip_geolocations(url_list)
        foreign_ips = [r for r in ip_geo_results if r.get('is_foreign')]
        
        
        encryption_info = ""
        if urls_info.get('has_encrypted_config'):
            encryption_info = f"""
##  加密配置解密结果
- 解密方法: {urls_info.get('decryption_method', '未知')}
- 从加密配置中提取 {decrypted_count} 个隐藏URL（标记为[解密]）
- **说明**: 使用加密隐藏URL是黑产APP的常用技术
"""
        
        
        url_stats = f"""
## URL提取统计
- 总计: {url_count} 个URL（已过滤SDK/开发工具/内网IP等无关地址，已去重）
- 正则提取: {regex_count} 个 | 解密提取: {decrypted_count} 个
"""

        
        ip_geo_section = ""
        if ip_geo_results:
            foreign = [r for r in ip_geo_results if r.get('is_foreign')]
            china = [
                r for r in ip_geo_results
                if not r.get('is_foreign') and r.get('country_code') not in ('', 'Unknown')
            ]
            unk = [r for r in ip_geo_results if r.get('country_code') in ('', 'Unknown')]
            ip_geo_section = "##  IP地址地理位置检测（GeoLite2）\n"
            if foreign:
                ip_geo_section += f"️ **发现 {len(foreign)} 个境外IP（高危）**:\n"
                for r in foreign:
                    ip_geo_section += (
                        f"  - 境外IP `{r['ip']}` → "
                        f"{r['country_name']} ({r['country_code']}) | "
                        f"来源URL: {r['url']}\n"
                    )
            if china:
                ip_geo_section += f"- 中国境内IP: {len(china)} 个\n"
                for r in china:
                    ip_geo_section += f"  - `{r['ip']}` → {r['country_name']} | 来源URL: {r['url']}\n"
            if unk:
                ip_geo_section += f"- 归属地未知IP: {len(unk)} 个\n"
                for r in unk:
                    ip_geo_section += f"  - `{r['ip']}` | 来源URL: {r['url']}\n"
        else:
            ip_geo_section = "##  IP地址地理位置检测\n- 未检测到公网IP直连\n"
        
        stage3_prompt = f"""你是一位移动应用安全专家。请分析以下APP中提取到的URL和IP地址，判断是否存在诈骗/黑产特征。

## APP信息
- 应用名称: {result.app_name}
- 包名: {result.package_name or '未知'}

## 前两阶段分析结论
- 阶段1（表层特征）: {result.stage1_result.reasoning if result.stage1_result else 'N/A'}
- 阶段2（架构行为）: {result.stage2_result.reasoning if result.stage2_result else 'N/A'}
{encryption_info}
{url_stats}
{ip_geo_section}
## 提取到的URL列表
{chr(10).join(url_list) if url_list else '未提取到业务相关URL'}

## 重要分析原则
必须过滤第三方服务域名，只关注业务特征域名：
- 忽略常见SDK域名，如有加密链接中的隐私政策或用户协议属于正常现象，不得作为恶意依据
- 关注点：APP自有的业务域名、服务器地址、加密配置中的URL

## 黑产URL/IP典型特征（重点关注）

### 最高优先级判定规则
- 境外IP直连：检测到IP地址归属地为中国境外 → 直接判定为诈骗APP

### 高风险特征（发现任一即为强烈诈骗信号）
- 高风险TLD后缀：`.xyz`/`.top`/`.vip`/`.cc`/`.site`/`.club`等廉价域名
- 随机乱码域名：无语义字符串如`xk8fj3.com`/`abc123xyz.top`
- 中国境内IP直连：直接使用中国境内公网IP访问（但是偶尔正常应用也会用这个方法）
- 非标准端口：使用`:8888`/`:9999`/`:6789`等端口
- 多域名备用：同一APP包含多个不同主域名（C2服务器切换特征）
- 从加密配置中提取：使用加密隐藏特征URL本身就是可疑行为

## 判定原则
1. 强信号诈骗APP：若为整体为中文APP且检测到中国境外硬编码IP
2. 判定为诈骗APP：业务域名存在多个高风险特征
3. 判定为良性APP：无境外IP，自有域名为正规企业域名，无随机乱码

### 4.URL为空或全部为良性的处理规则（强制执行）
- URL提取为空不得作为任何风险信号，沿用前两阶段结论
- URL为空仅作中性说明，尤其是分析现有前两阶段风险信号是否足够严重还是在第一阶段语义仅做验证

输出格式（严格遵守）重点参考应用语义功能
【URL风险分析】: <分析主要URL的风险特征，未提取到URL则说明无法通过URL判定>
【IP地理位置】: <公网IP及其归属地，如有境外IP则着重标注；无IP则填"无公网IP直连">
【三阶段最终判定】: <诈骗APP/良性APP>
【判定依据】: <综合当前阶段（如有数据的话）及三阶段的核心依据整理 50字以内>
"""
        
        stage_result.raw_llm_prompt = stage3_prompt
        llm_response = self._call_llm(stage3_prompt, "Stage3", "url_analysis")
        stage_result.raw_llm_response = llm_response
        
        
        stage_result = self._parse_stage3_response(llm_response, stage_result, result)

        
        if foreign_ips:
            stage_result.decision = DecisionResult.SCAM
            override_reason = ", ".join(
                f"{r.get('ip')}({r.get('country_code')})" for r in foreign_ips
            )
            stage_result.key_findings.append(f"境外IP强制判定: {override_reason}")
            if stage_result.reasoning:
                stage_result.reasoning = f"{stage_result.reasoning} | 境外IP强制判定: {override_reason}"
            else:
                stage_result.reasoning = f"境外IP强制判定: {override_reason}"
        
        return stage_result
    
    def _parse_stage3_response(self, response: str, stage_result: StageAnalysisResult,
                               result: FraudDetectionResult) -> StageAnalysisResult:
        
        if self._is_llm_error_response(response):
            stage_result.reasoning = f"阶段3请求失败: {response[:300]}"
            stage_result.decision = DecisionResult.NEED_DEEPER
            stage_result.should_continue = False
            return stage_result
        
        
        url_analysis = self._extract_field(response, "URL风险分析")
        if not url_analysis:
            url_analysis = self._extract_field(response, "URL分析")  
        ip_geo = self._extract_field(response, "IP地理位置")
        final_decision = (self._extract_field(response, "三阶段最终判定")
                         or self._extract_field(response, "最终判定"))  
        fraud_type = self._extract_field(response, "诈骗类型")
        reasoning = self._extract_field(response, "判定依据")
        
        stage_result.reasoning = reasoning
        
        
        if url_analysis:
            stage_result.key_findings.append(f"URL风险分析: {url_analysis[:100]}")
        if ip_geo:
            stage_result.key_findings.append(f"IP地理位置: {ip_geo[:100]}")
        
        
        if final_decision:
            
            final_decision_clean = final_decision.strip().replace('**', '').replace('*', '').strip()
            
            
            first_line = final_decision_clean.split('\n')[0].strip()
            
            if "诈骗" in first_line and "未发现" not in first_line and "不" not in first_line:
                stage_result.decision = DecisionResult.SCAM
                if fraud_type and fraud_type != "不适用":
                    result.fraud_category = self._map_fraud_category(fraud_type)
            elif "良性" in first_line or "暂无法明确判定" in first_line:
                stage_result.decision = DecisionResult.BENIGN
            else:
                
                stage_result.decision = DecisionResult.BENIGN
        else:
            
            stage_result.decision = DecisionResult.BENIGN
        
        stage_result.should_continue = False  
        
        return stage_result
    
    def _make_final_decision(self, result: FraudDetectionResult):
        
        
        
        decisions = []
        if result.stage1_result:
            decisions.append(result.stage1_result.decision)
        if result.stage2_result:
            decisions.append(result.stage2_result.decision)
        if result.stage3_result:
            decisions.append(result.stage3_result.decision)
        
        
        if DecisionResult.SCAM in decisions:
            result.final_decision = DecisionResult.SCAM
        
        elif all(d == DecisionResult.BENIGN for d in decisions):
            result.final_decision = DecisionResult.BENIGN
            result.fraud_category = FraudCategory.BENIGN
        
        elif result.stage3_result:
            result.final_decision = result.stage3_result.decision
        else:
            
            result.final_decision = DecisionResult.BENIGN
            result.fraud_category = FraudCategory.BENIGN

    def _normalize_final_decision(self, result: FraudDetectionResult):
        
        if result.final_decision == DecisionResult.REQUEST_FAILED:
            return

        if result.final_decision in (DecisionResult.SCAM, DecisionResult.BENIGN):
            return

        decisions = []
        if result.stage1_result:
            decisions.append(result.stage1_result.decision)
        if result.stage2_result:
            decisions.append(result.stage2_result.decision)
        if result.stage3_result:
            decisions.append(result.stage3_result.decision)

        
        if any(d in (DecisionResult.SCAM, DecisionResult.SUSPICIOUS) for d in decisions):
            result.final_decision = DecisionResult.SCAM
        else:
            result.final_decision = DecisionResult.BENIGN
            if result.fraud_category == FraudCategory.UNCERTAIN:
                result.fraud_category = FraudCategory.BENIGN
    
    def _review_evidence_chain(self, result: FraudDetectionResult) -> FraudDetectionResult:
        












        
        
        stage_decisions = []
        stage_reasonings = []
        suspicious_findings = []
        
        if result.stage1_result:
            stage_decisions.append(('Stage1', result.stage1_result.decision))
            stage_reasonings.append(f"Stage1: {result.stage1_result.reasoning}")
            
            for finding in result.stage1_result.key_findings:
                if any(kw in finding.lower() for kw in ['可疑', '诈骗', '仿冒', '随机', '乱码']):
                    suspicious_findings.append(finding)
        
        if result.stage2_result:
            stage_decisions.append(('Stage2', result.stage2_result.decision))
            stage_reasonings.append(f"Stage2: {result.stage2_result.reasoning}")
            for finding in result.stage2_result.key_findings:
                if any(kw in finding.lower() for kw in ['邀请码', '线路', '加密', '高风险']):
                    suspicious_findings.append(finding)
        
        if result.stage3_result:
            stage_decisions.append(('Stage3', result.stage3_result.decision))
            stage_reasonings.append(f"Stage3: {result.stage3_result.reasoning}")
            for finding in result.stage3_result.key_findings:
                if any(kw in finding.lower() for kw in ['随机域名', 'ip直连', '非标准端口', '加密配置']):
                    suspicious_findings.append(finding)
        
        
        decisions_only = [d for _, d in stage_decisions]
        need_review = False
        review_reason = ""
        
        
        if result.final_decision == DecisionResult.SCAM:
            if DecisionResult.BENIGN in decisions_only:
                need_review = True
                review_reason = "判定诈骗但部分阶段认为良性，需确认"
        
        
        elif result.final_decision == DecisionResult.BENIGN:
            if DecisionResult.SCAM in decisions_only or DecisionResult.SUSPICIOUS in decisions_only:
                need_review = True
                review_reason = "判定良性但存在可疑阶段判定，需确认"
            elif suspicious_findings:
                need_review = True
                review_reason = f"判定良性但发现{len(suspicious_findings)}个可疑特征，需确认"
        
        
        if DecisionResult.SCAM in decisions_only and DecisionResult.BENIGN in decisions_only:
            need_review = True
            review_reason = "阶段结论矛盾（同时有诈骗和良性判定）"
        
        
        if not need_review:
            logger.info(" 证据链一致，无需审查")
            return result
        
        
        logger.info(f"\n" + "="*50)
        logger.info(f" 触发证据链审查: {review_reason}")
        logger.info("="*50)
        
        result.evidence_review_triggered = True
        result.evidence_review_reason = review_reason
        
        
        brand_uncertain_note = ""
        if getattr(result, 'brand_verification_attempted_uncertain', False):
            brand_uncertain_note = f"""
## ️ 重要提示：品牌联网验证已执行
联网品牌验证已对"{result.app_name}"进行搜索核查，结论为"无法确定"（未确认为仿冒APP）。
请勿仅凭应用名称的语义联想或名称与某品牌相似就推断为仿冒——联网搜索已无法确证其为假冒软件。
如没有其他实质性欺诈证据（如恶意URL、诱导转账界面、随机乱码包名等），请维持良性判断。
"""
        review_prompt = f"""你是一位资深的移动应用安全专家。请审查以下诈骗检测分析结果，判断结论是否正确。{brand_uncertain_note}

## APP信息
- 名称: {result.app_name}
- 包名: {result.package_name or '未知'}

## 三阶段分析结论
{chr(10).join(stage_reasonings)}

## 各阶段判定
{chr(10).join([f'- {name}: {dec.value}' for name, dec in stage_decisions])}

## 当前最终判定
{result.final_decision.value}

## 触发审查原因
{review_reason}

## 发现的可疑特征
{chr(10).join(['- ' + f for f in suspicious_findings]) if suspicious_findings else '无明显可疑特征'}

## 请你进行最终裁决

### 分析要点
1. 各阶段的判断依据是否充分？
2. 是否存在被忽视的关键证据？
3. 矛盾之处如何解释？
4. 最终应该判定为诈骗还是良性？

### 重要原则
- 诈骗判定需要有实质性证据（如：乱码包名+诈骗类图标、投资诱导界面、加密隐藏的可疑URL等）
- 良性判定需要排除所有重大可疑特征
- 单一弱证据不足以定性，需要多个证据相互印证

## 输出格式
【证据充分性】: <充分/不充分/边界情况>
【矛盾解释】: <解释各阶段判定差异的原因>
【遗漏检查】: <是否有被忽视的关键点>
【最终裁决】: <诈骗APP/良性APP>
【裁决依据】: <核心判定理由，50字以内>
"""
        
        review_response = self._call_llm(review_prompt, "EvidenceReview", "chain_review")
        result.evidence_review_result = review_response
        
        
        final_verdict = self._extract_field(review_response, "最终裁决")
        verdict_reason = self._extract_field(review_response, "裁决依据")
        
        
        original_decision = result.final_decision
        
        if final_verdict:
            final_clean = final_verdict.strip().replace('**', '').replace('*', '')
            if "诈骗" in final_clean and "良性" not in final_clean:
                result.final_decision = DecisionResult.SCAM
            elif "良性" in final_clean:
                result.final_decision = DecisionResult.BENIGN
                result.fraud_category = FraudCategory.BENIGN
        
        
        if result.final_decision != original_decision:
            logger.info(f"️ 证据审查修正判定: {original_decision.value} → {result.final_decision.value}")
            result.reasoning_chain.append(f"[证据审查-修正] {verdict_reason}")
        else:
            logger.info(f" 证据审查确认判定: {result.final_decision.value}")
            result.reasoning_chain.append(f"[证据审查-确认] {verdict_reason}")
        
        return result
    
    def _finalize_result(self, result: FraudDetectionResult):
        
        
        summary = f"""
================================================================================
 诈骗检测结果报告
================================================================================
 APP: {result.app_name}
 包名: {result.package_name}
 版本: {result.version_name or '未知'} (TargetSDK: {result.target_sdk or '未知'})
--------------------------------------------------------------------------------
  最终判定: {result.final_decision.value}
 诈骗类型: {result.fraud_category.value}
--------------------------------------------------------------------------------
 执行阶段: {result.stages_executed}/3

 各阶段结果:
  - 阶段1 (表层特征): {result.stage1_result.decision.value if result.stage1_result else 'N/A'}
  - 阶段2 (架构行为): {result.stage2_result.decision.value if result.stage2_result else 'N/A'}
  - 阶段3 (URL分析): {result.stage3_result.decision.value if result.stage3_result else 'N/A'}

 推理链:
{chr(10).join('  - ' + r for r in result.reasoning_chain)}

 LLM调用次数: {len(result.llm_interactions)}
================================================================================
"""
        logger.info(summary)
        print(summary)
    
    
    
    def _extract_basic_info(self, apk_path: str) -> Dict:
        

        info = {'app_name': '', 'package_name': '', 'version_name': '', 'version_code': '', 'target_sdk': ''}

        
        try:
            import re as _re
            _apk_stem = os.path.splitext(os.path.basename(apk_path))[0]
            _safe_stem = _re.sub(r'[^\w\-.]', '_', _apk_stem)
            _project_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
            for _dir in ("data/images/extracted_testpy", "data/images/extracted"):
                _jp = os.path.join(_project_root, _dir, _safe_stem, "info.json")
                if os.path.exists(_jp):
                    import json as _json
                    with open(_jp, "r", encoding="utf-8") as _f:
                        cached = _json.load(_f)
                    if isinstance(cached, dict) and (cached.get("package") or cached.get("app_name")):
                        info['app_name'] = cached.get('app_name', '')
                        info['package_name'] = cached.get('package', '')
                        info['version_name'] = cached.get('version', '')
                        info['version_code'] = ''
                        info['target_sdk'] = ''
                        logger.info(f"[cache] 从 info.json 复用: app_name={info['app_name']}, package={info['package_name']}")
                        return info
        except Exception:
            pass  
        
        try:
            
            try:
                try:
                    from androguard.core.apk import APK
                except ImportError:
                    from androguard.core.bytecodes.apk import APK
                apk = APK(apk_path)
                info['package_name'] = apk.get_package() or ''
                info['app_name'] = apk.get_app_name() or ''
                info['version_name'] = apk.get_androidversion_name() or ''
                info['version_code'] = apk.get_androidversion_code() or ''
                info['target_sdk'] = str(apk.get_effective_target_sdk_version() or '')
                logger.info(f"[androguard] 提取成功: app_name={info['app_name']}, package={info['package_name']}, version={info['version_name']}, target_sdk={info['target_sdk']}")
                if info['app_name'] and info['package_name']:
                    return info
            except ImportError:
                logger.warning("androguard not installed, trying apktool...")
            except Exception as e:
                logger.warning(f"androguard extraction failed: {e}")
            
            
            if not info['package_name'] or not info['app_name']:
                try:
                    import subprocess
                    import tempfile
                    import xml.etree.ElementTree as ET
                    
                    
                    with tempfile.TemporaryDirectory() as tmpdir:
                        logger.info(f"[apktool] 尝试解码APK...")
                        result = subprocess.run(
                            ['apktool', 'd', '-f', '-s', apk_path, '-o', tmpdir],
                            capture_output=True,
                            text=True,
                            timeout=60
                        )
                        
                        if result.returncode == 0:
                            
                            manifest_path = os.path.join(tmpdir, 'AndroidManifest.xml')
                            if os.path.exists(manifest_path):
                                tree = ET.parse(manifest_path)
                                root = tree.getroot()
                                
                                
                                if not info['package_name']:
                                    info['package_name'] = root.get('package', '')
                                    logger.info(f"[apktool] 提取包名: {info['package_name']}")
                                
                                
                                ns = '{http://schemas.android.com/apk/res/android}'
                                if not info['version_name']:
                                    info['version_name'] = root.get(f'{ns}versionName', '')
                                if not info['version_code']:
                                    info['version_code'] = root.get(f'{ns}versionCode', '')
                                
                                if not info['target_sdk']:
                                    uses_sdk = root.find('uses-sdk')
                                    if uses_sdk is not None:
                                        info['target_sdk'] = uses_sdk.get(f'{ns}targetSdkVersion', '')
                                if info['version_name'] or info['target_sdk']:
                                    logger.info(f"[apktool] 提取版本信息: version={info['version_name']}, code={info['version_code']}, targetSDK={info['target_sdk']}")
                                
                                
                                if not info['app_name']:
                                    
                                    app_node = root.find('application')
                                    if app_node is not None:
                                        label = app_node.get('{http://schemas.android.com/apk/res/android}label', '')
                                        if label and not label.startswith('@'):
                                            info['app_name'] = label
                                            logger.info(f"[apktool] 提取APP名称: {info['app_name']}")
                                        elif label.startswith('@'):
                                            
                                            strings_path = os.path.join(tmpdir, 'res', 'values', 'strings.xml')
                                            if os.path.exists(strings_path):
                                                try:
                                                    strings_tree = ET.parse(strings_path)
                                                    for string_node in strings_tree.findall('.//string'):
                                                        if string_node.get('name') == label.replace('@string/', ''):
                                                            info['app_name'] = string_node.text or ''
                                                            logger.info(f"[apktool] 从strings.xml提取APP名称: {info['app_name']}")
                                                            break
                                                except Exception as e:
                                                    logger.debug(f"Failed to parse strings.xml: {e}")
                        else:
                            logger.warning(f"[apktool] 解码失败: {result.stderr[:200]}")
                except Exception as e:
                    logger.warning(f"[apktool] 备用方案失败: {e}")
            
        except Exception as e:
            logger.warning(f"Failed to extract basic info: {e}")
        
        
        if not info['app_name']:
            info['app_name'] = os.path.splitext(os.path.basename(apk_path))[0]
        
        return info
    
    def _extract_icon(self, apk_path: str, output_base_dir: str = None) -> Optional[str]:
        
        best_assets = self._extract_best_assets_with_test_extractor(apk_path, output_base_dir)
        if best_assets.get("best_icon"):
            return best_assets["best_icon"]
        logger.warning("[BestAssetExtractor] 未提取到 best_icon")
        return None
    
    def _extract_homepage_images(self, apk_path: str, output_base_dir: str = None) -> List[str]:
        
        best_assets = self._extract_best_assets_with_test_extractor(apk_path, output_base_dir)
        if best_assets.get("best_launch_image"):
            return [best_assets["best_launch_image"]]
        logger.warning("[BestAssetExtractor] 未提取到 best_launch_image")
        return []
    
    
    
    SCAM_FAMILY_FINGERPRINTS = [
        {
            'entry_pattern': r'^io\.dcloud\.PandoraEntry$',
            'description': 'DCloud/UniApp框架入口，诈骗APP高频使用的快速开发框架',
            'extra_check': None,
        },
        {
            'entry_pattern': r'^im\.[^.]+\.ui\.LaunchActivity$',
            'description': '基于Telegram源码修改的仿冒即时通讯APP',
            'extra_check': None,
        },
        {
            'entry_pattern': r'^com\.lt\.app\.MainActivity$',
            'description': '易门(Yimen)框架，灰产一键生成平台',
            'extra_check': None,
        },
        {
            'entry_pattern': r'^com\.dingding\.[^.]+\.[^.]*Activity$',
            'description': '仿冒钉钉(DingTalk)的企业办公通讯类诈骗APP',
            'extra_check': None,
        },
        {
            'entry_pattern': r'^org\.telegram\.ui\.LaunchActivity$',
            'description': '基于Telegram v9.6.6源码的仿冒通讯APP',
            'extra_check': {
                'version_name': '9.6.6',
                'compile_sdk_version': 33,
                'compile_sdk_codename': ['13', 'Tiramisu', 'REL'],
            },
        },
        {
            'entry_pattern': r'^com\.bslyun\.app\.activity\.MainActivity$',
            'description': '变色龙(BSLYun)灰黑产一键生成平台',
            'extra_check': None,
        },
        {
            'entry_pattern': r'^com\.pub\.[^.]+\.MainActivity$',
            'description': '围绕社会政策主题的诈骗APP家族',
            'extra_check': None,
        },
        {
            'entry_pattern': r'^com\.myapp\.app\.MainActivity$',
            'description': '使用通用模板com.myapp.app生成的APP，TargetSDK=28',
            'extra_check': {'target_sdk': 28},
        },
        {
            'entry_pattern': r'^com\.getmessage\.lite\.shell\.ShellSplashActivity$',
            'description': '使用GetMessage Shell壳的诈骗APP，TargetSDK=29',
            'extra_check': {'target_sdk': 29},
        },
        {
            
            
            'entry_pattern': r'\.SplashActivity$',
            'description': '使用包名+SplashActivity入口的通用模板APP，version=7.0.x & TargetSDK=35',
            'extra_check': {'target_sdk': 35, 'version_pattern': r'^7\.0\.\d+', 'package_prefix': True},
        },
    ]
    
    def _package_matches_uni_signature(self, package_name: str) -> bool:
        
        if not package_name:
            return False
        return bool(self.UNI_PACKAGE_SIGNATURE_RE.search(package_name.strip()))

    def _normalize_version_name(self, version: Any) -> str:
        
        if version is None:
            return ""
        norm = str(version).strip().lower()
        if norm.startswith('v'):
            norm = norm[1:]
        return norm

    def _match_compile_codename(self, expected: Any, actual: Any, compile_sdk_version: Any = None) -> bool:
        
        if expected is None:
            return True
        if actual is None:
            return False

        expected_values = expected if isinstance(expected, (list, tuple, set)) else [expected]

        def _canon(v: Any) -> str:
            return re.sub(r'[^a-z0-9]+', '', str(v).strip().lower())

        actual_canon = _canon(actual)
        expected_canons = {_canon(v) for v in expected_values if v is not None}

        
        if str(compile_sdk_version or '').strip() == '33' and actual_canon == 'rel' and (
            '13' in expected_canons or 'tiramisu' in expected_canons
        ):
            return True

        alias = {
            '13': {'13', 'tiramisu', 'android13'},
            'tiramisu': {'13', 'tiramisu', 'android13'},
            'android13': {'13', 'tiramisu', 'android13'},
            'rel': {'rel', 'release'},
            'release': {'rel', 'release'},
        }

        expanded_expected = set()
        for item in expected_canons:
            expanded_expected.update(alias.get(item, {item}))

        expanded_actual = alias.get(actual_canon, {actual_canon})
        return bool(expanded_expected & expanded_actual)

    def _infer_framework_from_family_fingerprint(self, family_match: Optional[Dict]) -> str:
        
        if not family_match:
            return ""

        activity = (family_match.get('matched_activity') or '').lower()
        desc = (family_match.get('description') or '').lower()

        if 'bslyun' in activity or '变色龙' in desc:
            return 'BSLYun/变色龙'
        if 'telegram' in activity or 'telegram' in desc:
            return 'Telegram仿冒系'
        if 'dingding' in activity or '钉钉' in desc:
            return '钉钉仿冒系'
        if 'getmessage' in activity or 'getmessage' in desc:
            return 'GetMessage Shell'
        if 'pandoraentry' in activity or 'dcloud' in desc or 'uniapp' in desc:
            return 'DCloud/UniApp'
        if '易门' in desc:
            return '易门模板系'

        return '可疑模板框架'

    def _detect_framework(self, apk_path: str, package_name: str = "") -> Dict:
        
        framework_info = {
            'framework': 'Unknown',
            'details': '',
            'encrypted_assets': False,
            'encrypted_assets_count': 0,
            'encrypted_assets_details': '',
            'scam_family_match': None,  
            'scam_family_details': '',  
        }
        
        try:
            with zipfile.ZipFile(apk_path, 'r') as zf:
                file_list = zf.namelist()
                
                
                encrypted_assets = self._detect_encrypted_assets(file_list)
                if encrypted_assets['found']:
                    framework_info['encrypted_assets'] = True
                    framework_info['encrypted_assets_count'] = encrypted_assets['count']
                    framework_info['encrypted_assets_details'] = encrypted_assets['details']
                    logger.info(f"[Stage2] A100 检测到{encrypted_assets['count']}个加密/乱码前端文件")
                
                
                family_match = self._detect_scam_family_fingerprint(apk_path)
                if family_match:
                    framework_info['scam_family_match'] = family_match
                    
                    framework_info['version_name'] = family_match.get('version_name', '')
                    framework_info['scam_family_details'] = (
                        f"️ 匹配诈骗APP家族指纹\n"
                        f"  入口Activity: {family_match.get('matched_activity', 'N/A')}\n"
                        f"  描述: {family_match['description']}\n"
                        f"  版本号: {family_match.get('version_name', '未知')}\n"
                        f"  TargetSDK: {family_match.get('target_sdk', '未知')}"
                    )
                    logger.info(f"[Stage2] ️ 匹配诈骗家族指纹: {family_match['description'][:50]}")

                pkg_name = (package_name or "").strip()
                if not pkg_name:
                    pkg_name = self._extract_basic_info(apk_path).get('package_name', '')

                family_framework = self._infer_framework_from_family_fingerprint(family_match)
                if family_framework:
                    framework_info['framework'] = family_framework
                    framework_info['details'] = f'检测到{family_framework}框架特征'
                else:
                    
                    
                    has_dcloud_file_markers = any('dcloud' in f.lower() or '__UNI__' in f for f in file_list)
                    has_uni_pkg_signature = self._package_matches_uni_signature(pkg_name)
                
                    if has_dcloud_file_markers or has_uni_pkg_signature:
                        framework_info['framework'] = 'DCloud/UniApp'
                        evidence = []
                        if has_dcloud_file_markers:
                            evidence.append('文件路径命中 dcloud/__UNI__')
                        if has_uni_pkg_signature:
                            evidence.append(f'包名命中模式({pkg_name})')

                        suffix = f"（{'；'.join(evidence)}）" if evidence else ''
                        framework_info['details'] = f'检测到DCloud/UniApp框架特征（高风险快速开发框架）{suffix}'
                    elif 'bslyun' in (pkg_name or '').lower() or any('bslyun' in f.lower() for f in file_list):
                        framework_info['framework'] = 'BSLYun/变色龙'
                        framework_info['details'] = '检测到BSLYun相关特征'

                    
                    elif any('libflutter.so' in f for f in file_list):
                        framework_info['framework'] = 'Flutter'
                        framework_info['details'] = '检测到Flutter框架'

                    
                    elif any(
                        marker in f.lower() for f in file_list for marker in (
                            'assets/index.android.bundle',
                            'libreactnativejni.so',
                            'libhermes.so',
                            'libjscexecutor.so',
                            'reactnative',
                        )
                    ) or any('react' in f.lower() and 'native' in f.lower() for f in file_list):
                        framework_info['framework'] = 'React Native'
                        framework_info['details'] = '检测到React Native框架'

                    
                    elif any('assets/www' in f or 'assets/index.html' in f for f in file_list):
                        framework_info['framework'] = 'WebView Hybrid'
                        framework_info['details'] = '检测到纯Web套壳应用（高风险）'

                    else:
                        framework_info['framework'] = 'Native/Unknown'
                        framework_info['details'] = '可能为原生开发或未知框架'
                
                
                if framework_info['scam_family_details']:
                    framework_info['details'] += f"\n\n##  诈骗APP家族指纹匹配\n{framework_info['scam_family_details']}"
                    
        except Exception as e:
            logger.warning(f"Framework detection failed: {e}")
        
        return framework_info
    
    def _detect_scam_family_fingerprint(self, apk_path: str) -> Optional[Dict]:
        











        launcher_activity = None
        candidate_activities = []
        package_name = None
        target_sdk = None
        version_name = None
        compile_sdk_version = None
        compile_sdk_codename = None
        
        
        try:
            try:
                from androguard.core.apk import APK
            except ImportError:
                from androguard.core.bytecodes.apk import APK
            
            apk = APK(apk_path)
            package_name = apk.get_package()
            target_sdk = apk.get_effective_target_sdk_version()
            version_name = apk.get_androidversion_name()
            compile_sdk_version = apk.get_attribute_value("manifest", "compileSdkVersion")
            compile_sdk_codename = apk.get_attribute_value("manifest", "compileSdkVersionCodename")
            
            
            main_activity = apk.get_main_activity()
            if main_activity:
                launcher_activity = main_activity
                logger.debug(f"[Fingerprint] Launcher Activity: {launcher_activity}")

            
            try:
                for act in apk.get_activities() or []:
                    if act and act not in candidate_activities:
                        candidate_activities.append(act)
            except Exception:
                pass
            
        except Exception as e:
            logger.warning(f"[Fingerprint] Androguard解析失败: {e}")
            
            
            try:
                import subprocess
                result = subprocess.run(
                    ['aapt', 'dump', 'badging', apk_path],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30
                )
                stdout_bytes = result.stdout or b''
                output_text = stdout_bytes.decode('utf-8', errors='ignore')
                if not output_text:
                    output_text = stdout_bytes.decode('gbk', errors='ignore')

                
                match = re.search(r"launchable-activity:\s*name='([^']+)'", output_text)
                if match:
                    launcher_activity = match.group(1)

                
                for act in re.findall(r"(?m)^(?:launchable-)?activity(?:-alias)?:\s*name='([^']+)'", output_text):
                    if act and act not in candidate_activities:
                        candidate_activities.append(act)
                
                
                pkg_match = re.search(r"package:\s*name='([^']+)'", output_text)
                if pkg_match:
                    package_name = pkg_match.group(1)
                
                
                sdk_match = re.search(r"targetSdkVersion:'(\d+)'", output_text)
                if sdk_match:
                    target_sdk = int(sdk_match.group(1))
                    
                
                ver_match = re.search(r"versionName='([^']+)'", output_text)
                if ver_match:
                    version_name = ver_match.group(1)

                
                compile_match = re.search(r"compileSdkVersion='([^']+)'", output_text)
                if compile_match:
                    compile_sdk_version = compile_match.group(1)
                codename_match = re.search(r"compileSdkVersionCodename='([^']+)'", output_text)
                if codename_match:
                    compile_sdk_codename = codename_match.group(1)

                
                if not launcher_activity and not candidate_activities:
                    xmltree = subprocess.run(
                        ['aapt', 'dump', 'xmltree', apk_path, 'AndroidManifest.xml'],
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30
                    )
                    xml_bytes = xmltree.stdout or b''
                    xml_text = xml_bytes.decode('utf-8', errors='ignore')
                    if not xml_text:
                        xml_text = xml_bytes.decode('gbk', errors='ignore')

                    name_re = re.compile(r'android:name\([^)]+\)="([^"]+)"')
                    in_activity_decl = False
                    for raw_line in xml_text.splitlines():
                        line = raw_line.strip()
                        if line.startswith('E: activity') or line.startswith('E: activity-alias'):
                            in_activity_decl = True
                            continue

                        if in_activity_decl:
                            m = name_re.search(line)
                            if m:
                                act = m.group(1)
                                if act and act not in candidate_activities:
                                    candidate_activities.append(act)
                                in_activity_decl = False
                                continue

                            if line.startswith('E:'):
                                in_activity_decl = False
                    
            except Exception as e2:
                logger.warning(f"[Fingerprint] aapt解析也失败: {e2}")
        
        if launcher_activity and launcher_activity not in candidate_activities:
            candidate_activities.insert(0, launcher_activity)

        if not launcher_activity and not candidate_activities:
            logger.debug("[Fingerprint] 无法提取Launcher Activity，跳过指纹检测")
            return None

        
        
        
        activities_to_check = candidate_activities if candidate_activities else ([launcher_activity] if launcher_activity else [])
        primary_activity = launcher_activity or (activities_to_check[0] if activities_to_check else '')
        
        logger.info(
            f"[Fingerprint] 入口Activity: {primary_activity}, 包名: {package_name}, "
            f"TargetSDK: {target_sdk}, Version: {version_name}, "
            f"compileSdkVersion: {compile_sdk_version}, compileSdkVersionCodename: {compile_sdk_codename}, "
            f"候选Activity数: {len(activities_to_check)}"
        )
        if not launcher_activity:
            logger.info(f"[Fingerprint] 未检测到LAUNCHER，启用Activity兜底匹配({len(activities_to_check)}个候选)")
        
        
        for activity_name in activities_to_check:
            for fingerprint in self.SCAM_FAMILY_FINGERPRINTS:
                pattern = fingerprint.get('entry_pattern')
                if not pattern:
                    continue
                
                
                if not re.search(pattern, activity_name):
                    continue
                
                
                extra = fingerprint.get('extra_check')
                if extra:
                    
                    expected_sdk = extra.get('target_sdk')
                    if expected_sdk:
                        if not target_sdk or int(target_sdk) != expected_sdk:
                            continue

                    
                    expected_version = extra.get('version_name')
                    if expected_version is not None:
                        if self._normalize_version_name(version_name) != self._normalize_version_name(expected_version):
                            continue
                    
                    
                    ver_pattern = extra.get('version_pattern')
                    if ver_pattern:
                        if not version_name or not re.match(ver_pattern, version_name):
                            continue

                    
                    expected_compile_sdk = extra.get('compile_sdk_version')
                    if expected_compile_sdk is not None:
                        
                        if compile_sdk_version is not None and str(compile_sdk_version) != str(expected_compile_sdk):
                            continue

                    
                    expected_compile_codename = extra.get('compile_sdk_codename')
                    if expected_compile_codename is not None:
                        if compile_sdk_codename is not None:
                            if not self._match_compile_codename(
                                expected_compile_codename,
                                compile_sdk_codename,
                                compile_sdk_version,
                            ):
                                continue
                    
                    
                    if extra.get('package_prefix'):
                        if not package_name or not activity_name.startswith(package_name + '.'):
                            continue
                
                
                result = {
                    'entry_pattern': pattern,
                    'description': fingerprint['description'],
                    'matched_activity': activity_name,
                    'package_name': package_name,
                    'target_sdk': target_sdk,
                    'version_name': version_name,
                    'compile_sdk_version': compile_sdk_version,
                    'compile_sdk_codename': compile_sdk_codename,
                }
                logger.info(f"[Fingerprint]  匹配诈骗家族指纹: {fingerprint['description'][:60]}")
                return result
        
        logger.debug(f"[Fingerprint] 未匹配到已知诈骗APP家族指纹")
        return None
    
    def _detect_encrypted_assets(self, file_list: List[str]) -> Dict:
        







        result = {
            'found': False,
            'count': 0,
            'details': '',
            'samples': []
        }
        
        encrypted_files = []
        
        for filename in file_list:
            
            if not filename.startswith('assets/'):
                continue
            
            
            basename = os.path.basename(filename)
            if not basename:  
                continue
            
            
            is_encrypted = False
            reason = ''
            
            
            non_printable = sum(1 for c in basename if not c.isprintable())
            if non_printable > 0:
                is_encrypted = True
                reason = f'含不可打印字符({non_printable}个)'
            
            
            elif len(basename) > 80 and not basename.endswith(('.js', '.css', '.json', '.html')):
                
                letter_count = sum(1 for c in basename if c.isalpha())
                digit_count = sum(1 for c in basename if c.isdigit())
                if letter_count > 30 and digit_count < letter_count * 0.3:
                    is_encrypted = True
                    reason = f'超长随机文件名({len(basename)}字符)'
            
            
            path_parts = filename.split('/')
            if len(path_parts) > 6:  
                random_dirs = sum(1 for p in path_parts if len(p) > 15 and p.isalpha())
                if random_dirs >= 3:
                    is_encrypted = True
                    reason = f'深度随机目录嵌套({len(path_parts)}层)'
            
            if is_encrypted:
                encrypted_files.append({
                    'path': filename[:100],
                    'reason': reason
                })
        
        if encrypted_files:
            result['found'] = True
            result['count'] = len(encrypted_files)
            result['samples'] = encrypted_files[:5]  
            
            details_parts = [f"A100 检测到 {len(encrypted_files)} 个加密/乱码前端文件:"]
            for f in encrypted_files[:3]:
                details_parts.append(f"  - {f['path'][:60]}... ({f['reason']})")
            
            result['details'] = '\n'.join(details_parts)
        
        return result
    
    def _extract_suspicious_strings(self, apk_path: str) -> List[str]:
        
        suspicious = []
        
        
        patterns = [
            r'邀请码', r'推荐码', r'invite.*code', r'referral',
            r'线路检测', r'线路', r'备用线路'
        ]
        
        try:
            
            import subprocess
            result = subprocess.run(
                ['strings', apk_path],
                capture_output=True, text=True, timeout=60
            )
            
            all_strings = result.stdout.split('\n')
            
            for s in all_strings:
                s = s.strip()
                if len(s) < 4 or len(s) > 200:
                    continue
                
                for pattern in patterns:
                    if re.search(pattern, s, re.IGNORECASE):
                        if s not in suspicious:
                            suspicious.append(s)
                        break
                        
        except Exception as e:
            logger.warning(f"String extraction failed: {e}")
        
        return suspicious[:50]  

    def _download_geoip_db(self) -> bool:
        
        if os.path.exists(self.geoip_db_path):
            return True
        if self._geoip_download_attempted:
            return False
        self._geoip_download_attempted = True

        if maxminddb is None:
            logger.warning("maxminddb not installed, skip GeoLite2 IP geolocation")
            return False

        geoip_url = (
            "https://github.com/P3TERX/GeoLite.mmdb/releases/latest/download/"
            "GeoLite2-Country.mmdb"
        )
        try:
            os.makedirs(os.path.dirname(self.geoip_db_path), exist_ok=True)
            logger.info(f"[GeoIP] downloading GeoLite2 database: {geoip_url}")
            urllib.request.urlretrieve(geoip_url, self.geoip_db_path)
            logger.info(f"[GeoIP] database ready: {self.geoip_db_path}")
            return True
        except Exception as e:
            logger.warning(f"[GeoIP] download failed: {e}")
            return False

    def _get_geoip_reader(self):
        
        if self._geoip_reader is not None:
            return self._geoip_reader
        if maxminddb is None:
            return None
        if not os.path.exists(self.geoip_db_path) and not self._download_geoip_db():
            return None
        try:
            self._geoip_reader = maxminddb.open_database(self.geoip_db_path)
            return self._geoip_reader
        except Exception as e:
            logger.warning(f"[GeoIP] failed to open database: {e}")
            return None

    def _is_private_ip(self, host: str) -> bool:
        
        try:
            addr = ipaddress.ip_address(host)
            return (
                addr.is_private
                or addr.is_loopback
                or addr.is_link_local
                or addr.is_reserved
                or addr.is_multicast
                or addr.is_unspecified
            )
        except Exception:
            return False

    def _extract_public_ips_from_urls(self, url_list: List[str]) -> List[Tuple[str, str]]:
        
        ips = []
        seen = set()
        for raw in url_list or []:
            url = (raw or "").strip()
            if url.startswith("[解密] "):
                url = url[5:].strip()
            try:
                host = (urlparse(url).hostname or "").strip()
            except Exception:
                host = ""
            if not host:
                continue
            try:
                ipaddress.ip_address(host)
            except ValueError:
                continue
            if self._is_private_ip(host):
                continue
            key = (host, url)
            if key in seen:
                continue
            seen.add(key)
            ips.append((host, url))
        return ips

    def _check_ip_geolocations(self, url_list: List[str]) -> List[Dict[str, Any]]:
        
        ip_pairs = self._extract_public_ips_from_urls(url_list)
        if not ip_pairs:
            return []

        reader = self._get_geoip_reader()
        if not reader:
            return []

        results = []
        for ip, src_url in ip_pairs:
            try:
                rec = reader.get(ip) or {}
                country = rec.get("country") or {}
                names = country.get("names") or {}
                code = country.get("iso_code") or "Unknown"
                name = names.get("zh-CN") or names.get("en") or "Unknown"
                is_foreign = code not in ("CN", "Unknown", "")
            except Exception:
                code = "Unknown"
                name = "Unknown"
                is_foreign = False
            results.append({
                "ip": ip,
                "url": src_url,
                "country_code": code,
                "country_name": name,
                "is_foreign": is_foreign,
            })
        return results
    
    def _extract_all_urls_for_stage3(self, apk_path: str, decryption_results: Dict) -> Dict:
        











        result = {
            'all_urls': [],          
            'decrypted_urls': [],    
            'regex_urls': [],        
            'url_count': 0,
            'has_encrypted_config': False,
            'decryption_method': ''
        }

        
        filter_keywords = [
            
            'github', 'github.com', 'githubusercontent',
            'android', 'android.com', 'developer.android',
            'google', 'googleapis', 'gstatic', 'googleusercontent',
            'apple.com', 'apple.com/app', 'itunes.apple',
            
            'dcloud', 'dcloud.net.cn', 'dcloud.io',
            'facebook', 'fbcdn', 'fb.com',
            'firebase', 'firebaseio',
            'jquery', 'jsdelivr', 'cdnjs', 'bootcdn',
            'alipay', 'alipayobjects',  
            'weixin', 'qq.com', 'weixin.qq.com',  
            
            'w3.org', 'w3c.org', 'schema.org','developer.mozilla.org',
            'apache.org', 'maven', 'gradle',
            'adobe.com', 'adobe.io','www.jiguang.cn','hicloud.com','dbankcloud.com',
            
            'analytics', 'crashlytics', 'bugly',
            'umeng', 'growingio','youtube',
            
            'dbank', 'amap.com', 'baidu.com', 'aliyun.com', 'mob.com',
            
            'localhost', '127.0.0.1',
            'example.com', 'test.com',
            '.svg', '.png', '.jpg', '.gif', '.ico',  
        ]

        
        exact_url_filter = {
            'https://daily.m.zzx9.cn',
            'https://auth.wosms.cn',
            'https://m.zzx.cnklog.com',
            'https://ms.zzx9.cn',
            'https://msv6.wosms.cn',
            'http://192.168.62.1:58001',
        }

        
        host_blocklist = {
            
            'quilljs.com', 'feross.org', 'momentjs.com', 'vuejs.org', 'lodash.com',
            'underscorejs.org', 'npms.io', 'html2canvas.hertzen.com', 'hertzen.com',
            'stackoverflow.com', 'msdn.microsoft.com', 'bugzilla.mozilla.org',
            'html.spec.whatwg.org', 'tools.ietf.org', 'schemas.openxmlformats.org',
            
            'api.map.baidu.com', 'webapi.amap.com', 'restapi.amap.com',
            'turing.captcha.qcloud.com', 'static.meiqia.com', 'edge-api.meiqia.com',
            
            'capacitorjs.com', 'ionicframework.com', 'open.oppomobile.com',
            'developer.huawei.com', 'dev.mi.com', 'dev.vivo.com.cn', 'developer.honor.com',
            
            'docs.github.com', 'github.io', 'raw.githubusercontent.com', 'gist.github.com',
        }

        
        host_prefix_patterns = [
            re.compile(r'^grs\.dbankcloud\.'),
            re.compile(r'^metrics[^.]*\.hicloud\.com$'),
            re.compile(r'^data-[^.]*\.push\.dbankcloud\.com$'),
            re.compile(r'^grs\.platform\.dbankcloud\.ru$'),
        ]

        def _host_match(host: str, rule_host: str) -> bool:
            return host == rule_host or host.endswith('.' + rule_host)

        def _should_filter_by_host(url: str) -> bool:
            try:
                parsed = urlparse(url)
                host = (parsed.hostname or '').lower().strip()
            except Exception:
                host = ''

            if not host:
                return False

            
            try:
                addr = ipaddress.ip_address(host)
                
                if (addr.is_private or addr.is_loopback or
                        addr.is_link_local or addr.is_reserved or
                        addr.is_multicast or addr.is_unspecified):
                    return True
                
                return False
            except ValueError:
                pass  

            if any(_host_match(host, blocked) for blocked in host_blocklist):
                return True

            if any(pat.search(host) for pat in host_prefix_patterns):
                return True

            return False
                
        
        url_pattern = re.compile(
            r'https?://(?:'
            r'[a-zA-Z0-9][-a-zA-Z0-9_.]*(?:\.[a-zA-Z0-9][-a-zA-Z0-9_.]*)+|'  
            r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}'  
            r')(?::\d+)?[^\s\'"<>()]*',
            re.IGNORECASE
        )
        
        seen_urls = set()  
        
        
        if decryption_results.get('decrypted_urls'):
            result['has_encrypted_config'] = True
            result['decryption_method'] = decryption_results.get('method', '未知')
            for url in decryption_results.get('decrypted_urls', []):
                url_clean = url.strip().rstrip('/')
                if url_clean and url_clean not in seen_urls:
                    
                    url_lower = url_clean.lower()
                    should_filter = url_clean.rstrip('/') in exact_url_filter
                    if not should_filter:
                        should_filter = any(kw in url_lower for kw in filter_keywords)
                    if not should_filter:
                        should_filter = _should_filter_by_host(url_clean)
                    if not should_filter:
                        seen_urls.add(url_clean)
                        result['decrypted_urls'].append(url_clean)
                        result['all_urls'].append(f"[解密] {url_clean}")
        
        
        try:
            with zipfile.ZipFile(apk_path, 'r') as zf:
                for file_info in zf.filelist:
                    name = file_info.filename
                    
                    if name.endswith(('.json', '.js', '.html', '.xml', '.properties', '.txt', '.cfg', '.ini', '.conf')):
                        try:
                            content_bytes = zf.read(name)
                            try:
                                content = content_bytes.decode('utf-8')
                            except:
                                content = content_bytes.decode('latin-1', errors='ignore')
                            
                            
                            found_urls = url_pattern.findall(content)
                            for url in found_urls:
                                url_clean = url.strip().rstrip('/')
                                
                                
                                url_lower = url_clean.lower()
                                should_filter = url_clean.rstrip('/') in exact_url_filter
                                if not should_filter:
                                    should_filter = any(kw in url_lower for kw in filter_keywords)
                                if not should_filter:
                                    should_filter = _should_filter_by_host(url_clean)
                                
                                if not should_filter and url_clean not in seen_urls:
                                    seen_urls.add(url_clean)
                                    result['regex_urls'].append(url_clean)
                                    result['all_urls'].append(url_clean)
                                    
                        except Exception:
                            continue
                            
        except Exception as e:
            logger.warning(f"URL extraction failed: {e}")
        
        result['url_count'] = len(result['all_urls'])
        
        
        if len(result['all_urls']) > 50:
            result['all_urls'] = result['all_urls'][:50]
            result['truncated'] = True
        
        return result

    def _extract_and_decrypt_urls(self, apk_path: str) -> Dict:
        







        urls_info = {
            'urls': [],
            'decryption_info': '',
            'encrypted_configs_found': False,
            'suspicious_features': []
        }
        
        
        high_priority_paths = [
            'assets/apps/',        
            'assets/data/',        
            'assets/www/',         
            'assets/source/',      
        ]
        
        
        url_pattern = re.compile(
            r'https?://[a-zA-Z0-9][-a-zA-Z0-9_.]*(?:\.[a-zA-Z0-9][-a-zA-Z0-9_.]*)+(?::\d+)?[^\s\'"<>()]*'
        )
        
        try:
            with zipfile.ZipFile(apk_path, 'r') as zf:
                file_list = [f.filename for f in zf.filelist]
                
                
                is_dcloud = any('dcloud' in f.lower() or '__UNI__' in f for f in file_list)
                is_webview = any('assets/www' in f for f in file_list)
                
                for name in file_list:
                    
                    is_priority = any(p in name for p in high_priority_paths)
                    
                    
                    if name.endswith(('.json', '.js', '.html', '.xml', '.dat', '.enc', '.properties')):
                        try:
                            content_bytes = zf.read(name)
                            try:
                                content = content_bytes.decode('utf-8')
                            except:
                                content = content_bytes.decode('latin-1', errors='ignore')
                            
                            
                            content_stripped = content.strip()
                            is_encrypted = self._looks_encrypted(content_stripped)
                            
                            if is_encrypted and len(content_stripped) > 100:
                                urls_info['encrypted_configs_found'] = True
                                urls_info['suspicious_features'].append(f"发现加密配置: {name}")
                                logger.info(f"[Stage3] 发现加密配置文件: {name}")
                                
                                
                                decrypted = self._try_decrypt_config(content_stripped)
                                if decrypted:
                                    urls_info['decryption_info'] += f" 成功解密: {name} (方法: {decrypted['method']})\n"
                                    content = decrypted['content']
                                    if decrypted['urls']:
                                        for url in decrypted['urls']:
                                            if url not in urls_info['urls']:
                                                urls_info['urls'].append(url)
                                                logger.info(f"[Stage3] 解密出URL: {url}")
                                else:
                                    urls_info['decryption_info'] += f" 解密失败: {name} (可能使用自定义加密)\n"
                            
                            
                            found_urls = url_pattern.findall(content)
                            for url in found_urls:
                                
                                if not any(x in url for x in [
                                    'adobe.com', 'w3.org', 'jquery.com', 'google.com',
                                    'dcloud.net.cn', 'schema.org', 'apache.org', 'android.com',
                                    'googleapis.com', 'gstatic.com'
                                ]):
                                    if url not in urls_info['urls']:
                                        urls_info['urls'].append(url)
                                        if is_priority:
                                            logger.info(f"[Stage3] 从 {name} 提取URL: {url}")
                                        
                        except Exception as e:
                            pass
            
            
            if urls_info['encrypted_configs_found']:
                urls_info['suspicious_features'].append(" 使用配置文件加密（黑产常用技术）")
                        
        except Exception as e:
            logger.warning(f"URL extraction failed: {e}")
        
        return urls_info
    
    def _try_decrypt_config(self, content: str) -> Optional[Dict]:
        
        
        
        result = self.config_decryptor.decrypt(content)
        if result.success and result.method != 'plaintext':
            return {
                'method': result.method,
                'content': result.decrypted_content,
                'urls': result.extracted_urls
            }
        
        
        try:
            import base64
            
            content_std = content.replace('-', '+').replace('_', '/')
            
            padding = 4 - len(content_std) % 4
            if padding != 4:
                content_std += '=' * padding
            
            decoded = base64.b64decode(content_std)
            
            
            try:
                text = decoded.decode('utf-8')
            except:
                text = decoded.decode('latin-1', errors='ignore')
            
            printable_ratio = sum(1 for c in text if c.isprintable() or c.isspace()) / len(text) if text else 0
            
            if printable_ratio > 0.7 and 'http' in text.lower():
                urls = re.findall(r'https?://[^\s"\'<>]+', text)
                return {
                    'method': 'Base64 URL Safe',
                    'content': text,
                    'urls': urls
                }
        except:
            pass
        
        return None
    
    def _looks_encrypted(self, content: str) -> bool:
        
        if not content or len(content) < 50:
            return False
        
        
        if re.match(r'^[A-Za-z0-9+/]{50,}={0,2}$', content.strip()):
            return True
        
        
        if re.match(r'^[A-Za-z0-9_-]{50,}={0,2}$', content.strip()):
            return True
        
        
        if re.match(r'^[0-9A-Fa-f]{64,}$', content.strip()):
            return True
        
        
        
        if not content.strip().startswith('{') and not content.strip().startswith('['):
            
            unique_chars = len(set(content[:200]))  
            if unique_chars > 40:  
                return True
        
        return False
    
    def _extract_field(self, text: str, field_name: str) -> str:
        
        
        
        
        
        
        
        start_pattern = rf"(?:[#*\s]*)【{field_name}】(?:[#*\s]*)[：:]?"
        
        
        
        end_pattern = r"(?=\n\s*(?:[#*\s]*)【|$)"
        
        pattern = f"{start_pattern}\s*(.*?){end_pattern}"
        match = re.search(pattern, text, re.DOTALL)
        
        if match:
            return match.group(1).strip()
        return ""
    
    def _map_fraud_category(self, category_str: str) -> FraudCategory:
        
        mapping = {
            "证券期货": FraudCategory.SECURITIES_FUTURES,
            "数字货币": FraudCategory.CRYPTOCURRENCY,
            "影视": FraudCategory.FILM_INVESTMENT,
            "科技创新": FraudCategory.TECH_INVESTMENT,
            "政府资助": FraudCategory.GOVERNMENT_FUNDING,
            "养老医疗": FraudCategory.HEALTHCARE_PENSION,
            "退款清退": FraudCategory.REFUND_SERVICE,
            "购物返利": FraudCategory.SHOPPING_REBATE,
            "兼职任务": FraudCategory.GIG_TASK,
            "企业办公": FraudCategory.ENTERPRISE_COMM,
            "客服": FraudCategory.CUSTOMER_SERVICE,
            "支付钱包": FraudCategory.PAYMENT_WALLET,
        }
        
        for key, value in mapping.items():
            if key in category_str:
                return value
        
        return FraudCategory.UNCERTAIN
    
    def save_result(self, result: FraudDetectionResult, output_dir: str = "data/outputs"):
        
        os.makedirs(output_dir, exist_ok=True)
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"fraud_detection_{result.package_name}_{timestamp}.json"
        filepath = os.path.join(output_dir, filename)
        
        
        output = {
            '分析概要': {
                'apk文件': result.apk_path,
                '应用名称': result.app_name,
                '包名': result.package_name,
                '版本号': result.version_name,
                '版本代码': result.version_code,
                'TargetSDK': result.target_sdk,
                '分析时间': result.analysis_time,
                '最终判定': result.final_decision.value,
                '诈骗类型': result.fraud_category.value,
                '执行阶段数': result.stages_executed,
                'LLM调用次数': len(result.llm_interactions),
            },
            '消融配置快照': {
                '模块开关': {
                    'stage1': bool(self.ablation_config.get('stage1', True)),
                    'stage2': bool(self.ablation_config.get('stage2', True)),
                    'stage3': bool(self.ablation_config.get('stage3', True)),
                    'evidence_review': bool(self.ablation_config.get('evidence_review', True)),
                },
                '特征消融': {k: bool(v) for k, v in self.feature_ablation.items()},
                '特征启用态': {k: (not bool(v)) for k, v in self.feature_ablation.items()},
            },
            '阶段结果摘要': {
                'stage1': {
                    'decision': result.stage1_result.decision.value if result.stage1_result else None,
                    'reasoning': result.stage1_result.reasoning if result.stage1_result else None,
                    'key_findings': result.stage1_result.key_findings if result.stage1_result else [],
                } if result.stage1_result else None,
                'stage2': {
                    'decision': result.stage2_result.decision.value if result.stage2_result else None,
                    'reasoning': result.stage2_result.reasoning if result.stage2_result else None,
                    'key_findings': result.stage2_result.key_findings if result.stage2_result else [],
                } if result.stage2_result else None,
                'stage3': {
                    'decision': result.stage3_result.decision.value if result.stage3_result else None,
                    'reasoning': result.stage3_result.reasoning if result.stage3_result else None,
                    'key_findings': result.stage3_result.key_findings if result.stage3_result else [],
                } if result.stage3_result else None,
            },
            '提取的特征': {
                'icon_description': result.icon_description,
                'icon_path': result.icon_path,
                'homepage_paths': result.homepage_paths,
                'detected_framework': result.detected_framework,
                'extracted_urls': result.extracted_urls[:20],
                'suspicious_strings': result.suspicious_strings[:20],
            },
            '推理链': result.reasoning_chain,
            
            
            'LLM完整交互记录': result.llm_interactions,
        }
        
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(output, f, ensure_ascii=False, indent=2)
        
        logger.info(f" 结果已保存（包含{len(result.llm_interactions)}条完整LLM交互）: {filepath}")
        return filepath



def analyze_apk(apk_path: str, dashscope_client=None, **detector_kwargs) -> FraudDetectionResult:
    
    detector = HierarchicalFraudDetector(dashscope_client, **detector_kwargs)
    return detector.analyze(apk_path)


if __name__ == '__main__':
    import sys
    if len(sys.argv) > 1:
        result = analyze_apk(sys.argv[1])
        print(f'\nFinal Decision: {result.decision}\n')
    else:
        print('Usage: python hierarchical_fraud.py <path_to_apk>')
