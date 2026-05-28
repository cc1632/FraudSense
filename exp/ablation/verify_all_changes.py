#!/usr/bin/env python3






import json
import os
import sys
import glob
from datetime import datetime

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_ROOT)

APK_DIR = "/Users/gyc/Desktop/Maliciousapkks/testurls/testfolder"
EXTERNAL_CACHE_DIR = "/Users/gyc/Desktop/testurls_test"
OUTPUT_DIR = os.path.join(PROJECT_ROOT, "exp/ablation/results")


def test_main_detector_routing():
    
    from src.scam_intent.hierarchical_fraud import HierarchicalFraudDetector, DecisionResult

    print("=" * 80)
    print(" 测试1: 主流程初始化 & API路由验证")
    print("=" * 80)

    detector = HierarchicalFraudDetector(
        enable_multimodal_cache=True,
        external_cache_dir=EXTERNAL_CACHE_DIR,
    )

    
    if detector.local_llm_client is not None:
        print(" 本地LLM客户端已初始化 -> 纯文本分析将使用本地vLLM")
    else:
        print("️  本地LLM客户端不可用 -> 纯文本分析将回退到DashScope云端")

    
    print(f" 外部缓存目录: {detector.external_cache_dir}")

    
    apk_files = sorted(glob.glob(os.path.join(APK_DIR, "*.apk")))
    all_results = []

    for i, apk_path in enumerate(apk_files):
        print(f"\n{'=' * 60}")
        print(f" 分析APK [{i+1}/{len(apk_files)}]: {os.path.basename(apk_path)}")
        print(f"{'=' * 60}")

        result = detector.analyze(apk_path)
        
        
        report = {
            "apk": os.path.basename(apk_path),
            "package_name": result.package_name,
            "app_name": result.app_name,
            "final_decision": result.final_decision.value,
            "stages_executed": result.stages_executed,
            "llm_request_failed": result.llm_request_failed,
            "interactions": [],
        }

        vision_cache_hit = False
        local_model_used = False
        dashscope_text_used = False
        dashscope_search_used = False

        for interaction in result.llm_interactions:
            fn = interaction.get("function", "")
            mode = interaction.get("request_context", {}).get("execution_mode", "unknown")
            has_image = interaction.get("has_image", False)
            enable_search = interaction.get("enable_search", False)
            cache_hit = interaction.get("cache_hit", False)
            duration = interaction.get("duration_seconds", 0)

            entry = {
                "function": fn,
                "execution_mode": mode,
                "has_image": has_image,
                "enable_search": enable_search,
                "cache_hit": cache_hit,
                "duration_s": duration,
            }
            report["interactions"].append(entry)

            if mode == "external_cache_hit":
                vision_cache_hit = True
            if mode == "history_reuse":
                vision_cache_hit = True  
            if "LocalLLM" in str(interaction.get("response", "")) or mode == "live_api_call":
                
                pass

        report["vision_cache_hit"] = vision_cache_hit
        all_results.append(report)

        print(f"\n APK分析报告: {result.app_name} ({result.package_name})")
        print(f"   决策: {result.final_decision.value}")
        print(f"   执行阶段数: {result.stages_executed}")
        print(f"   请求失败: {result.llm_request_failed}")
        print(f"   LLM交互次数: {len(result.llm_interactions)}")
        print(f"   视觉缓存命中: {vision_cache_hit}")
        
        for j, entry in enumerate(report["interactions"]):
            marker = "" if entry["has_image"] else ("" if entry["enable_search"] else "")
            cache_tag = " ️缓存" if entry["cache_hit"] else " 实时"
            print(f"   [{j}] {marker} {entry['function']}: mode={entry['execution_mode']}{cache_tag} ({entry['duration_s']:.2f}s)")

    
    print(f"\n{'=' * 80}")
    print(" 全局汇总")
    print(f"{'=' * 80}")
    total_interactions = sum(len(r["interactions"]) for r in all_results)
    cache_hits = sum(1 for r in all_results for i in r["interactions"] if i["cache_hit"])
    live_calls = sum(1 for r in all_results for i in r["interactions"] if not i["cache_hit"])
    vision_hits = sum(1 for r in all_results if r["vision_cache_hit"])
    
    print(f"总LLM交互: {total_interactions}")
    print(f"缓存命中: {cache_hits}, 实时请求: {live_calls}")
    print(f"视觉缓存命中APK: {vision_hits}/{len(all_results)}")
    print(f"本地LLM可用: {detector.local_llm_client is not None}")

    
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_path = os.path.join(OUTPUT_DIR, f"routing_verification_{ts}.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(all_results, f, ensure_ascii=False, indent=2)
    print(f"\n结果已保存: {out_path}")
    
    return all_results


def test_ablation_single_apk():
    
    from src.scam_intent.hierarchical_fraud import HierarchicalFraudDetector, DecisionResult

    print(f"\n{'=' * 80}")
    print(" 测试3: 消融实验验证 (使用第1个APK)")
    print(f"{'=' * 80}")

    apk_files = sorted(glob.glob(os.path.join(APK_DIR, "*.apk")))
    if not apk_files:
        print(" 无APK文件!")
        return
    
    test_apk = apk_files[0]
    print(f"测试APK: {os.path.basename(test_apk)}")

    ablation_tests = [
        {
            "name": "Full Model (baseline)",
            "ablation_config": {"stage1": True, "stage2": True, "stage3": True, "evidence_review": True},
            "feature_ablation": None,
        },
        {
            "name": "w/o Stage1",
            "ablation_config": {"stage1": False, "stage2": True, "stage3": True, "evidence_review": True},
            "feature_ablation": None,
        },
        {
            "name": "w/o Stage2",
            "ablation_config": {"stage1": True, "stage2": False, "stage3": True, "evidence_review": True},
            "feature_ablation": None,
        },
        {
            "name": "w/o Text",
            "ablation_config": None,
            "feature_ablation": {"text": True, "brand_verification": False, "multimodal": False,
                                  "framework_functionality": False, "encryption_obfuscation": False},
        },
        {
            "name": "w/o Brand Verification",
            "ablation_config": None,
            "feature_ablation": {"text": False, "brand_verification": True, "multimodal": False,
                                  "framework_functionality": False, "encryption_obfuscation": False},
        },
        {
            "name": "w/o Multimodal",
            "ablation_config": None,
            "feature_ablation": {"text": False, "brand_verification": False, "multimodal": True,
                                  "framework_functionality": False, "encryption_obfuscation": False},
        },
        {
            "name": "w/o Framework",
            "ablation_config": None,
            "feature_ablation": {"text": False, "brand_verification": False, "multimodal": False,
                                  "framework_functionality": True, "encryption_obfuscation": False},
        },
        {
            "name": "w/o Encryption",
            "ablation_config": None,
            "feature_ablation": {"text": False, "brand_verification": False, "multimodal": False,
                                  "framework_functionality": False, "encryption_obfuscation": True},
        },
    ]

    results = []
    for test in ablation_tests:
        print(f"\n--- {test['name']} ---")
        kwargs = {
            "enable_multimodal_cache": True,
            "external_cache_dir": EXTERNAL_CACHE_DIR,
        }
        if test["ablation_config"]:
            kwargs["ablation_config"] = test["ablation_config"]
        if test["feature_ablation"]:
            kwargs["feature_ablation"] = test["feature_ablation"]

        detector = HierarchicalFraudDetector(**kwargs)
        r = detector.analyze(test_apk)

        
        n_interactions = len(r.llm_interactions)
        functions_called = [i["function"] for i in r.llm_interactions]
        has_vision = any(i.get("has_image") for i in r.llm_interactions)
        has_search = any(i.get("enable_search") for i in r.llm_interactions)

        row = {
            "variant": test["name"],
            "decision": r.final_decision.value,
            "stages_executed": r.stages_executed,
            "llm_calls": n_interactions,
            "functions": functions_called,
            "has_vision": has_vision,
            "has_search": has_search,
            "request_failed": r.llm_request_failed,
        }
        results.append(row)

        print(f"  决策: {r.final_decision.value}, 阶段: {r.stages_executed}, LLM调用: {n_interactions}")
        print(f"  函数: {functions_called}")
        print(f"  视觉: {has_vision}, 搜索: {has_search}, 请求失败: {r.llm_request_failed}")

        
        if test["name"] == "w/o Stage1":
            if "vision_preparse" in functions_called or "surface_analysis" in functions_called:
                print("   ERROR: Stage1应被跳过但仍有Stage1函数调用!")
            else:
                print("   Stage1已正确跳过")

        if test["name"] == "w/o Stage2":
            if "architecture_analysis" in functions_called:
                print("   ERROR: Stage2应被跳过但仍有Stage2函数调用!")
            else:
                print("   Stage2已正确跳过")

        if test["name"] == "w/o Multimodal":
            if has_vision:
                print("   ERROR: 多模态已消融但仍有视觉请求!")
            else:
                print("   多模态已正确消融(无视觉请求)")

        if test["name"] == "w/o Text":
            
            for interaction in r.llm_interactions:
                if interaction.get("function") == "surface_analysis":
                    if "暂未提取" in interaction.get("prompt", "") or "消融" in interaction.get("prompt", ""):
                        print("   文本特征消融: prompt中正确标注了'暂未提取'")
                    else:
                        print("  ️  文本特征消融: prompt中未发现'暂未提取'标记")
                    break

    
    print(f"\n{'=' * 80}")
    print(" 消融实验汇总表")
    print(f"{'=' * 80}")
    print(f"{'Variant':<30} {'Decision':<15} {'Stages':<8} {'LLM':<6} {'Vision':<8} {'Search':<8} {'Failed':<8}")
    print("-" * 93)
    for row in results:
        print(f"{row['variant']:<30} {row['decision']:<15} {row['stages_executed']:<8} "
              f"{row['llm_calls']:<6} {str(row['has_vision']):<8} {str(row['has_search']):<8} "
              f"{str(row['request_failed']):<8}")

    
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_path = os.path.join(OUTPUT_DIR, f"ablation_verification_{ts}.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(results, f, ensure_ascii=False, indent=2)
    print(f"\n结果已保存: {out_path}")
    
    return results


if __name__ == "__main__":
    print("=" * 80)
    print(f" 系统验证测试 - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"   APK目录: {APK_DIR}")
    print(f"   外部缓存: {EXTERNAL_CACHE_DIR}")
    print("=" * 80)

    
    routing_results = test_main_detector_routing()

    
    ablation_results = test_ablation_single_apk()

    print(f"\n{'=' * 80}")
    print(" 所有测试完成")
    print(f"{'=' * 80}")
