# ============================================
# ACI Policy Check Tool
# 작성자: 엄민용
# 목적: ACI 정책 설정 검증 및 표준 준수 확인
# ============================================

import requests
import sys
import yaml

# 한글 출력 깨짐 방지 (Windows 환경)
sys.stdout.reconfigure(encoding='utf-8')

# SSL 인증서 경고 메시지 비활성화
requests.packages.urllib3.disable_warnings()


# ============================================
# 설정 파일 로드
# ============================================
def load_config(config_path="config.yaml"):
    """
    config.yaml 파일에서 설정값 로드
    
    Args:
        config_path: 설정 파일 경로
    Returns:
        dict: 설정값 딕셔너리
    """
    with open(config_path, 'r', encoding='utf-8') as f:
        return yaml.safe_load(f)


# ============================================
# 함수 정의
# ============================================

def login(session, config):
    """
    APIC 로그인 함수
    
    Args:
        session: requests.Session 객체
        config: 설정값 딕셔너리
    Returns:
        bool: 로그인 성공 여부
    """
    apic = config["apic"]["host"]
    auth = {
        "aaaUser": {
            "attributes": {
                "name": config["apic"]["username"],
                "pwd": config["apic"]["password"]
            }
        }
    }
    resp = session.post(f"{apic}/api/aaaLogin.json", json=auth, verify=False)
    return resp.ok


def get_tenants(session, config):
    """
    전체 Tenant 목록 조회
    - fvTenant: ACI Tenant 클래스 (고정값)
    
    Args:
        session: 로그인된 세션 객체
        config: 설정값 딕셔너리
    Returns:
        list: Tenant 목록
    """
    apic = config["apic"]["host"]
    resp = session.get(f"{apic}/api/class/fvTenant.json", verify=False)
    return resp.json()["imdata"]


def get_epgs(session, config):
    """
    전체 EPG 목록 조회
    - fvAEPg: ACI EPG 클래스 (고정값)
    
    Args:
        session: 로그인된 세션 객체
        config: 설정값 딕셔너리
    Returns:
        list: EPG 목록
    """
    apic = config["apic"]["host"]
    resp = session.get(f"{apic}/api/class/fvAEPg.json", verify=False)
    return resp.json()["imdata"]


def get_contracts(session, config):
    """
    전체 Contract 목록 조회
    - vzBrCP: ACI Contract 클래스 (고정값)
    
    Args:
        session: 로그인된 세션 객체
        config: 설정값 딕셔너리
    Returns:
        list: Contract 목록
    """
    apic = config["apic"]["host"]
    resp = session.get(f"{apic}/api/class/vzBrCP.json", verify=False)
    return resp.json()["imdata"]


def get_filters(session, config):
    """
    전체 Filter 목록 조회
    - vzFilter: ACI Filter 클래스 (고정값)
    
    Args:
        session: 로그인된 세션 객체
        config: 설정값 딕셔너리
    Returns:
        list: Filter 목록
    """
    apic = config["apic"]["host"]
    resp = session.get(f"{apic}/api/class/vzFilter.json", verify=False)
    return resp.json()["imdata"]


def print_tenant_list(tenants):
    """
    Tenant 목록 출력
    
    Args:
        tenants: get_tenants()에서 반환된 Tenant 목록
    """
    print("=" * 50)
    print("ACI Tenant List")
    print("=" * 50)
    print(f"\nTotal Tenants: {len(tenants)}\n")
    
    for tenant in tenants:
        name = tenant["fvTenant"]["attributes"]["name"]
        descr = tenant["fvTenant"]["attributes"].get("descr", "")
        print(f"  - {name:20} | {descr[:30]}")


def check_epg_health(epgs):
    """
    EPG 상태 검증
    - 설정 상태가 applied가 아닌 EPG 감지
    
    Args:
        epgs: get_epgs()에서 반환된 EPG 목록
    """
    print("\n" + "=" * 50)
    print("EPG Health Check")
    print("=" * 50)
    
    issues = []
    
    for epg in epgs:
        attr = epg["fvAEPg"]["attributes"]
        name = attr["name"]
        dn = attr["dn"]
        
        # dn에서 Tenant 이름 추출
        parts = dn.split("/")
        tenant = parts[1].replace("tn-", "") if len(parts) > 1 else "unknown"
        
        # configSt: 설정 상태 확인
        config_st = attr.get("configSt", "")
        if config_st != "applied":
            issues.append({
                "tenant": tenant,
                "epg": name,
                "issue": f"Config not applied ({config_st})"
            })
    
    print(f"\nTotal EPGs: {len(epgs)}")
    print(f"Issues Found: {len(issues)}")
    
    if issues:
        print("\n[EPG Issues]")
        print("-" * 50)
        for item in issues:
            print(f"  [{item['tenant']}] {item['epg']:20} - {item['issue']}")
    else:
        print("\nAll EPGs are properly configured.")


def check_security_policy(contracts, filters):
    """
    보안 정책 검증
    - PermitAll 등 위험한 Contract 감지
    - 너무 광범위한 Filter 감지
    
    Args:
        contracts: Contract 목록
        filters: Filter 목록
    """
    print("\n" + "=" * 50)
    print("Security Policy Check")
    print("=" * 50)
    
    # 위험 키워드 목록
    risky_keywords = ["permitall", "permit_all", "any", "allow_all", "allowall"]
    
    # 위험한 Contract 감지
    risky_contracts = []
    for contract in contracts:
        attr = contract["vzBrCP"]["attributes"]
        name = attr["name"].lower()
        dn = attr["dn"]
        
        parts = dn.split("/")
        tenant = parts[1].replace("tn-", "") if len(parts) > 1 else "unknown"
        
        for keyword in risky_keywords:
            if keyword in name:
                risky_contracts.append({
                    "tenant": tenant,
                    "name": attr["name"],
                    "risk": "Overly permissive contract name"
                })
                break
    
    # 위험한 Filter 감지
    risky_filters = []
    for f in filters:
        attr = f["vzFilter"]["attributes"]
        name = attr["name"].lower()
        dn = attr["dn"]
        
        parts = dn.split("/")
        tenant = parts[1].replace("tn-", "") if len(parts) > 1 else "unknown"
        
        for keyword in risky_keywords:
            if keyword in name:
                risky_filters.append({
                    "tenant": tenant,
                    "name": attr["name"],
                    "risk": "Overly permissive filter name"
                })
                break
    
    # 결과 출력
    total_risks = len(risky_contracts) + len(risky_filters)
    
    print(f"\nTotal Contracts: {len(contracts)}")
    print(f"Total Filters: {len(filters)}")
    print(f"Security Risks Found: {total_risks}")
    
    if risky_contracts:
        print("\n[Risky Contracts] - Review Recommended")
        print("-" * 50)
        for item in risky_contracts:
            print(f"  [{item['tenant']:15}] {item['name']:25} - {item['risk']}")
    
    if risky_filters:
        print("\n[Risky Filters] - Review Recommended")
        print("-" * 50)
        for item in risky_filters:
            print(f"  [{item['tenant']:15}] {item['name']:25} - {item['risk']}")
    
    if total_risks == 0:
        print("\nNo obvious security risks detected.")
    else:
        print(f"\n※ {total_risks} potential security issue(s) found.")
        print("  Please review the above items for compliance.")


def print_summary(tenants, epgs, contracts, security_risks):
    """
    전체 요약 리포트 출력
    
    Args:
        tenants: Tenant 목록
        epgs: EPG 목록
        contracts: Contract 목록
        security_risks: 보안 위험 개수
    """
    print("\n" + "=" * 50)
    print("Policy Check Summary")
    print("=" * 50)
    print(f"\n  Tenants:    {len(tenants)}")
    print(f"  EPGs:       {len(epgs)}")
    print(f"  Contracts:  {len(contracts)}")
    print(f"  Security Risks: {security_risks}")
    print("\n" + "=" * 50)


# ============================================
# 메인 실행부
# ============================================
if __name__ == "__main__":
    # 설정 파일 로드
    config = load_config()
    
    # 세션 생성
    session = requests.Session()
    
    # 로그인 시도
    if login(session, config):
        print("Login Success\n")
        
        # 1. Tenant 목록 조회
        tenants = get_tenants(session, config)
        print_tenant_list(tenants)
        
        # 2. EPG 상태 검증
        epgs = get_epgs(session, config)
        check_epg_health(epgs)
        
        # 3. Contract/Filter 조회
        contracts = get_contracts(session, config)
        filters = get_filters(session, config)
        
        # 4. 보안 정책 검증
        check_security_policy(contracts, filters)
        
        # 5. 전체 요약
        # 위험 개수 계산
        risky_keywords = ["permitall", "permit_all", "any", "allow_all", "allowall"]
        risk_count = 0
        for c in contracts:
            name = c["vzBrCP"]["attributes"]["name"].lower()
            if any(k in name for k in risky_keywords):
                risk_count += 1
        for f in filters:
            name = f["vzFilter"]["attributes"]["name"].lower()
            if any(k in name for k in risky_keywords):
                risk_count += 1
        
        print_summary(tenants, epgs, contracts, risk_count)
    else:
        print("Login Failed")