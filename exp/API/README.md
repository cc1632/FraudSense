# API模型对比目录

本目录用于"只换API，不换方法"：

- 主流程直接调用 `src/scam_intent/hierarchical_fraud.py`
- 早停机制、品牌复核、证据审查触发逻辑沿用该文件
- 仅替换底层文本调用接口（Qwen/DeepSeek/Gemini/GLM）

## 脚本

1) Hierarchical方法多API评估（APK输入）

```bash
python exp/API/api_model_matrix.py --apk-input /path/to/one.apk
python exp/API/api_model_matrix.py --apk-input /path/to/apk_dir --limit 20
```

说明：

- 不再支持模拟运行，所有调用均为真实 API 请求。
- Stage1 图像输入只使用 `src/scam_intent/test.py` 提取结果：`best_icon` 与 `best_launch_image`。

输出:

- `exp/API/results/api_matrix_*.json`
- `exp/API/results/api_matrix_trace_*.jsonl`

2) API可用性检查（真实调用）

```bash
python exp/API/model_availability_check.py
```
