# İP3 Task 2 — Kural Motoru Entegrasyon Kontratı (Ömer → `ReliabilityPipeline`)

Bu belge, Ömer Faruk Kocabaş'ın geliştirdiği **Task 2 (48 Protokol/Özellik Tutarlılık Kuralı)** modülünün Mustafa'nın geliştirdiği Task 1, 3, 4, 5, 6 ve 7 (`ReliabilityPipeline`, `evaluate.py`, `cli.py`) bileşenlerine tek satır kod değişikliği gerektirmeden takılabilmesi için kesin arayüz ve doğrulama sözleşmesini tanımlar.

---

## 1. Beklenen Dosya ve Sınıf Konumları

| Dosya / Sembol | Zorunlu Konum | Açıklama |
| :--- | :--- | :--- |
| Kural Sözleşmesi (YAML) | `contracts/consistency_rules.yaml` | `R01`–`R48` kural tanımları, toleransları ($\tau_k$), doygunluk ölçekleri ($\kappa_k$), ilgili özellik listeleri ve protokol koşulları. |
| Kural Motoru Modülü | `src/sezgi/ip3/rules.py` | `ConsistencyRuleEngine` sınıfını içermelidir. |
| Birim Testleri | `tests/ip3/test_rules.py` | 48 kuralın pozitif, negatif, sınır durumları ve `enable_r33` geçiş testleri. |

---

## 2. Zorunlu Sınıf İmzası (`RuleEngineProtocol`)

`src/sezgi/ip3/pipeline.py` içindeki `load_rule_engine_or_raise(cfg, enable_r33=...)` fonksiyonu sınıfı tam şu imzayla yükler:

```python
from sezgi.ip3.config import IP3Config
from sezgi.ip3.interfaces import RuleEvaluationResult

class ConsistencyRuleEngine:
    def __init__(self, cfg: IP3Config, *, enable_r33: bool = False) -> None:
        ...

    @property
    def rule_ids(self) -> tuple[str, ...]:
        # Tam 48 benzersiz kimlik: ("R01", "R02", ..., "R48")
        ...

    @property
    def enable_r33(self) -> bool:
        ...

    @property
    def rules_sha256(self) -> str:
        # contracts/consistency_rules.yaml dosyasının 64 karakterlik SHA-256 hex özeti
        ...

    def evaluate(
        self, df: pd.DataFrame, *, enable_r33: bool | None = None
    ) -> RuleEvaluationResult:
        ...
```

---

## 3. Otomatik Doğrulanan Değişmezler (`validate_rule_engine_contract`)

Entegrasyon sırasında `validate_rule_engine_contract(engine, cfg, sample_df)` aşağıdaki **7 zorunlu kuralı** otomatik test eder:

1. **Protokol Uyumluluğu:** `isinstance(engine, RuleEngineProtocol)` → `True`.
2. **Kural Kimlikleri:** `len(engine.rule_ids) == 48` ve tam sıra `("R01", ..., "R48")`.
3. **SHA-256 Bütünlüğü:** `rules_sha256`, `contracts/consistency_rules.yaml` dosyasının 64 karakterlik geçerli hex özeti olmalıdır.
4. **Özellik Sırası:** `RuleEvaluationResult.feature_names == cfg.verifiable_66` (tam kanonik 66 özellik sırası; `10 non_verifiable` özellik asla dahil edilmez).
5. **Sayısal Aralıklar:** `violations (N, 48)` ve `feature_suspicion (N, 66)` tamamen sonlu ve `[0.0, 1.0]` aralığında; `feature_violation_count (N, 66)` negatif olmayan tamsayı (`int32`).
6. **`R33` Bayrağı (`D-IP3-5`):** `evaluate(df, enable_r33=False)` çağrısında `res.r33_enabled is False` ve `res.violations[:, 32] == 0.0` (sıfır ihlal) olmalıdır. `evaluate(df, enable_r33=True)` çağrısında `R33` aktifleşir.
7. **Determinizm ve Yan Etki Yokluğu:** Aynı DataFrame iki kez verildiğinde bit-düzeyinde özdeş sonuç üretilmeli ve girdi `df` yerinde (in-place) **değiştirilmemelidir**.

---

## 4. Yasaklı Müdahaleler ve Entegrasyon Test Komutu

- İP1/İP2 dosyalarına (özellikle `src/sezgi/ip2/injection/propagation.py` dosyasına) dokunulmayacaktır.
- Kural eşikleri `test` bölmesinden öğrenilmeyecek; `train` temiz akışlarda doğal E6 (`flow_iat_min < 0` / `flow_duration < 0`) hariç `FPR <= 0.1%` hedeflenecektir.
- Task 2 branch'i birleştirildiğinde uyumluluk tek komutla doğrulanır:

```powershell
$env:PYTHONPATH="src"
conda run --no-capture-output -n sezgi python -m sezgi.ip3 check-rules --config configs/ip3.yaml
conda run --no-capture-output -n sezgi pytest tests/ip1/ tests/ip2/ tests/ip3/ -v
```
