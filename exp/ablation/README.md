# Ablation Experiments (exp/ablation)

本目录实现两类消融实验，并默认启用多模态缓存（首次分析写缓存，后续命中复用），用于减少重复的 Icon/首页视觉请求。

说明：实验按真实模型调用执行，不包含 mock 路径。

## 1) 模块级消融（Stage 与 Evidence Review）

脚本: `exp/ablation/module_ablation_experiment.py`

示例:

```bash
python exp/ablation/module_ablation_experiment.py \
  --data-json /path/to/labeled_apks.json \
  --cache-dir data/outputs/multimodal_cache
```

输出指标: Acc/Prec/Rec/F1，以及 Stage1/2/3/Review 开关状态与多模态缓存命中统计。

## 2) 特征级消融（5类）

脚本: `exp/ablation/feature_ablation_experiment.py`

5类特征:
- Stage 1: 文本特征（应用名/包名）
- Stage 1: 品牌仿冒验证（联网校验）
- Stage 1: 多模态（Icon+首页）
- Stage 2: 框架与功能特征
- Stage 2/3: 加密与混淆特征

示例:

```bash
python exp/ablation/feature_ablation_experiment.py \
  --data-json /path/to/labeled_apks.json \
  --cache-dir data/outputs/multimodal_cache
```

输出指标: Acc/Prec/Rec/F1 与 ΔF1，并包含多模态缓存命中统计。

## 数据格式

`--data-json` 需要 JSON 数组，每项示例:

```json
[
  {
    "apk_path": "/abs/path/to/a.apk",
    "label": 1
  },
  {
    "path": "/abs/path/to/b.apk",
    "label": 0
  }
]
```

字段兼容: `apk_path`/`path`/`file`。
