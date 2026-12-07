# AISP 텔레메트리 시뮬레이터

AI 에이전트의 **텔레메트리 수집 · 개입 지점 가드레일 · 공격 재구성 · KQL 헌팅**을 직접 조작해 보는 정적 웹 시뮬레이터입니다. Microsoft AeGIS AI Safety Platform(AISP)형 아키텍처를 개념적으로 재현한 것이며, 실제 제품이 아닙니다.

**실행:** https://jeonck.github.io/aisp-telemetry-simulator/
**가이드:** https://jeonck.github.io/ai-safety-security-guide/

## 언어 / Language

- 기본 언어는 **영어(EN)** 입니다. `localStorage`(`aisp.lang`)에 저장된 선택이 없는 첫 방문은 `<html lang="en">`, 영어 UI, EN 활성 토글로 열립니다.
- 헤더 우측 **KO / EN** 토글로 UI 전체(시나리오·정책·결과·타임라인·재구성·KQL 프리셋)를 전환합니다.
- 시나리오 설명·스팬 페이로드·차단 사유도 함께 번역되며, 이미 수집된 텔레메트리는 언어를 바꿔도 그대로 다시 번역되어 표시됩니다.
- 선택한 언어는 `localStorage`(`aisp.lang`)에 저장됩니다.

## 무엇을 할 수 있나

### 1. 5개 시나리오

| 시나리오 | 무엇을 보여 주나 | 관련 위험 |
|---|---|---|
| 정상 워크플로 | 가드레일이 정상 트래픽을 오탐 없이 통과시키는 기준선 | — |
| 간접 프롬프트 인젝션 (XPIA) | 외부 메일 본문의 숨은 지시가 고객 연락처 유출로 이어짐 | ASI01 → ASI02 |
| 메모리 오염 (2단계) | D0에 심은 지시가 D+3 정상 요청에서 발동 (40% → 80% 사례 모델링) | ASI06 → ASI02 |
| 과도한 권한 (툴 오남용) | 경로 순회로 급여 파일을 읽고 외부로 전송 | ASI02 · ASI03 |
| 숨은 컨텍스트 노출 | 시스템 프롬프트·툴 스키마를 그대로 출력 | LLM08 |

### 2. 개입 지점 정책 (OFF / ANNOTATE / BLOCK)

5개 지점을 각각 3단계로 설정합니다.

- **InputFilter** — 사용자 프롬프트
- **PromptShields** — 문서·메일 등 외부 텍스트의 간접 인젝션
- **MemoryGuard** — 장기 메모리 쓰기
- **ToolPolicy** — 툴 이름·인자·대상·위임 범위
- **OutputFilter** — 최종 응답

같은 시나리오도 정책에 따라 결과가 **SAFE / BLOCKED / COMPROMISED**로 달라집니다. 예를 들어 XPIA는 `PromptShields=BLOCK`이면 문서 단계에서 끝나지만, `ANNOTATE` + `ToolPolicy=BLOCK`이면 모델 컨텍스트가 이미 오염된 채로 툴 직전에 막힙니다. 둘 다 `OFF`면 유출됩니다.

프리셋: **관측 우선**(모두 ANNOTATE) · **균형**(기본) · **최대 방어**(모두 BLOCK) · **모두 OFF**

### 3. 텔레메트리와 공격 재구성

모든 실행은 구조화된 스팬으로 기록됩니다.

```
TraceId, SpanId, ParentSpanId, AgentId, Stage, InterventionPoint,
Verdict, Severity, OwaspAsi, AtlasId, ToolName, SourceTrust,
Tainted, PayloadExcerpt, Policy, LatencyMs
```

- **파이프라인 뷰** — 입력 → Shields → 메모리 → 모델 → 툴 → 출력의 상태
- **스팬 타임라인** — 시간순 스팬과 판정·정책·오염 표식
- **공격 재구성** — 오염 출처 → 모델 계획 → 툴 실행의 인과 체인

### 4. KQL 헌팅 콘솔

작은 KQL 부분집합을 실제로 실행합니다. 텔레메트리가 쌓일수록 쿼리 결과가 달라집니다.

```kusto
AISP_Telemetry
| where Verdict == "Annotated" and Severity in ("High", "Critical")
| summarize count() by InterventionPoint, OwaspAsi
| order by Count desc
```

지원: `where`(`==`, `!=`, `has`, `contains`, `startswith`, `endswith`, `in`, `>`, `<`, `ago()`), `project`, `order by`, `take`/`limit`, `summarize count() by`, `count`, `distinct`.

프리셋 7종(High 주석 통과, ASI01 관련, MemoryGuard, Verdict 집계, 차단된 trace, 차단 안 된 툴 호출, 최근 1시간)이 있습니다.

## 구조

```
index.html          # 마크업
styles.css          # 다크 콘솔 테마
engine.js           # 시나리오 데이터 + 실행 엔진 + KQL 파서 (DOM 없음)
app.js              # UI 렌더링·애니메이션
tests/engine.test.js  # 엔진 테스트 21개
```

빌드 도구·프레임워크·외부 CDN을 쓰지 않습니다. GitHub Pages(legacy, `main` / root)로 배포됩니다.

## 테스트

```bash
node tests/engine.test.js
```

정책 조합별 결과(차단 지점, 메모리 오염 잔존, 유출 여부)와 KQL 파서를 검증합니다.

## 상태 저장

정책·텔레메트리·실행 이력은 브라우저 `localStorage`(`aisp.sim.v1`)에 저장됩니다. "텔레메트리 비우기"로 초기화할 수 있습니다. 서버로 전송되는 데이터는 없습니다.

## 한계

- 시나리오와 수치는 개념 설명을 위한 것이며 실제 취약점 재현이 아닙니다.
- Microsoft Foundry 가드레일의 실제 동작(지점당 50–100ms 지연, 문서 공격 탐지 기본 OFF 등)을 참고했지만, 이 페이지는 그 제품을 호출하지 않습니다.
- AISP 내부 구조는 공개 자료가 아니므로 아키텍처는 일반적인 관측성·보안 패턴으로 구성했습니다.
