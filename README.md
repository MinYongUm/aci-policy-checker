# ACI Policy Check Tool

Cisco ACI 정책 설정을 검증하고 보안 위험을 감지하는 Python 도구입니다.

## 기능

- Tenant 목록 조회
- EPG 설정 상태 검증
- Contract/Filter 보안 정책 검증
- PermitAll 등 위험한 정책 감지

## 설치
```
pip install -r requirements.txt
```

## 사용법

1. `config.yaml.example`을 `config.yaml`로 복사
2. APIC 정보 수정
3. 실행: `python policy_check.py`

## 출력 예시
```
==================================================
Security Policy Check
==================================================

Total Contracts: 10
Total Filters: 13
Security Risks Found: 3

[Risky Contracts] - Review Recommended
--------------------------------------------------
  [TenantA        ] VRF_SVR_PermitAll         - Overly permissive contract name
  [TenantB        ] VRF_SVR_PermitAll         - Overly permissive contract name

[Risky Filters] - Review Recommended
--------------------------------------------------
  [TenantA        ] PermitAll                 - Overly permissive filter name

※ 3 potential security issue(s) found.
  Please review the above items for compliance.
```

## 환경

- Python 3.12.2
- Cisco ACI APIC