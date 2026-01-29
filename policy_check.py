# ============================================
# ACI Policy Check Tool
# 작성자: [본인 이름]
# 목적: ACI 정책 설정 검증 및 표준 준수 확인
# ============================================

import requests
import sys
import yaml
import re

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


def load_rules(rules_path="rules/standard_rules.yaml"):
    """
    검증 규칙 파일 로드
    
    Args:
        rules_path: 규칙 파일 경로
    Returns:
        dict: 규칙 딕셔너리
    """
    with open(rules_path, 'r', encoding='utf-8') as f:
        return yaml.safe_load(f)


# ============================================
# API 함수 정의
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


def get_bds(session, config):
    """
    전체 Bridge Domain 목록 조회
    - fvBD: ACI BD 클래스 (고정값)
    
    Args:
        session: 로그인된 세션 객체
        config: 설정값 딕셔너리
    Returns:
        list: BD 목록
    """
    apic = config["apic"]["host"]
    resp = session.get(f"{apic}/api/class/fvBD.json", verify=False)
    return resp.json()["imdata"]


# ============================================
# 검증 함수 정의
# ============================================

def check_tenant_naming(tenants, rules):
    """
    Tenant 네이밍 규칙 검증
    
    Args:
        tenants: Tenant 목록
        rules: 검증 규칙
    Returns:
        list: 위반 항목 목록
    """
    issues = []
    pattern = rules["naming_rules"]["tenant"]["pattern"]
    exceptions = rules["exceptions"]["tenants"]
    
    for tenant in tenants:
        name = tenant["fvTenant"]["attributes"]["name"]
        
        # 예외 목록은 건너뜀
        if name in exceptions:
            continue
        
        # 정규식 패턴 검증
        if not re.match(pattern, name):
            issues.append({
                "type": "Tenant",
                "name": name,
                "rule": rules["naming_rules"]["tenant"]["description"]
            })
    
    return issues


def check_epg_naming(epgs, rules):
    """
    EPG 네이밍 규칙 검증
    
    Args:
        epgs: EPG 목록
        rules: 검증 규칙
    Returns:
        list: 위반 항목 목록
    """
    issues = []
    pattern = rules["naming_rules"]["epg"]["pattern"]
    exception_tenants = rules["exceptions"]["tenants"]
    
    for epg in epgs:
        attr = epg["fvAEPg"]["attributes"]
        name = attr["name"]
        dn = attr["dn"]
        
        # Tenant 추출
        parts = dn.split("/")
        tenant = parts[1].replace("tn-", "") if len(parts) > 1 else "unknown"
        
        # 예외 Tenant는 건너뜀
        if tenant in exception_tenants:
            continue
        
        # 정규식 패턴 검증
        if not re.match(pattern, name):
            issues.append({
                "type": "EPG",
                "tenant": tenant,
                "name": name,
                "rule": rules["naming_rules"]["epg"]["description"]
            })
    
    return issues


def check_security_policy(contracts, filters, rules):
    """
    보안 정책 검증
    - 위험한 키워드가 포함된 Contract/Filter 감지
    
    Args:
        contracts: Contract 목록
        filters: Filter 목록
        rules: 검증 규칙
    Returns:
        tuple: (위험한 Contract 목록, 위험한 Filter 목록)
    """
    risky_keywords = rules["security_rules"]["risky_keywords"]
    exception_tenants = rules["exceptions"]["tenants"]
    exception_contracts = rules["exceptions"]["contracts"]
    
    risky_contracts = []
    risky_filters = []
    
    # Contract 검증
    for contract in contracts:
        attr = contract["vzBrCP"]["attributes"]
        name = attr["name"]
        name_lower = name.lower()
        dn = attr["dn"]
        
        parts = dn.split("/")
        tenant = parts[1].replace("tn-", "") if len(parts) > 1 else "unknown"
        
        # 예외 처리
        if tenant in exception_tenants or name in exception_contracts:
            continue
        
        # 위험 키워드 검증
        for keyword in risky_keywords:
            if keyword in name_lower:
                risky_contracts.append({
                    "tenant": tenant,
                    "name": name,
                    "risk": "Overly permissive contract name"
                })
                break
    
    # Filter 검증
    for f in filters:
        attr = f["vzFilter"]["attributes"]
        name = attr["name"]
        name_lower = name.lower()
        dn = attr["dn"]
        
        parts = dn.split("/")
        tenant = parts[1].replace("tn-", "") if len(parts) > 1 else "unknown"
        
        # 예외 처리
        if tenant in exception_tenants:
            continue
        
        # 위험 키워드 검증
        for keyword in risky_keywords:
            if keyword in name_lower:
                risky_filters.append({
                    "tenant": tenant,
                    "name": name,
                    "risk": "Overly permissive filter name"
                })
                break
    
    return risky_contracts, risky_filters


def check_epg_health(epgs, rules):
    """
    EPG 상태 검증
    - 설정 상태가 applied가 아닌 EPG 감지
    
    Args:
        epgs: EPG 목록
        rules: 검증 규칙
    Returns:
        list: 문제 있는 EPG 목록
    """
    issues = []
    exception_tenants = rules["exceptions"]["tenants"]
    
    for epg in epgs:
        attr = epg["fvAEPg"]["attributes"]
        name = attr["name"]
        dn = attr["dn"]
        
        parts = dn.split("/")
        tenant = parts[1].replace("tn-", "") if len(parts) > 1 else "unknown"
        
        # 예외 Tenant 건너뜀
        if tenant in exception_tenants:
            continue
        
        config_st = attr.get("configSt", "")
        if config_st != "applied":
            issues.append({
                "tenant": tenant,
                "epg": name,
                "issue": f"Config not applied ({config_st})"
            })
    
    return issues


# ============================================
# 출력 함수 정의
# ============================================

def print_tenant_list(tenants):
    """
    Tenant 목록 출력
    """
    print("=" * 60)
    print("ACI Tenant List")
    print("=" * 60)
    print(f"\nTotal Tenants: {len(tenants)}\n")
    
    for tenant in tenants:
        name = tenant["fvTenant"]["attributes"]["name"]
        descr = tenant["fvTenant"]["attributes"].get("descr", "")
        print(f"  - {name:20} | {descr[:30]}")


def print_naming_issues(tenant_issues, epg_issues):
    """
    네이밍 규칙 위반 출력
    """
    print("\n" + "=" * 60)
    print("Naming Convention Check")
    print("=" * 60)
    
    total_issues = len(tenant_issues) + len(epg_issues)
    print(f"\nNaming Issues Found: {total_issues}")
    
    if tenant_issues:
        print("\n[Tenant Naming Issues]")
        print("-" * 60)
        for item in tenant_issues:
            print(f"  {item['name']:20} - {item['rule']}")
    
    if epg_issues:
        print("\n[EPG Naming Issues]")
        print("-" * 60)
        for item in epg_issues:
            print(f"  [{item['tenant']:15}] {item['name']:20} - {item['rule']}")
    
    if total_issues == 0:
        print("\nAll naming conventions are followed.")


def print_epg_health(issues):
    """
    EPG 상태 검증 결과 출력
    """
    print("\n" + "=" * 60)
    print("EPG Health Check")
    print("=" * 60)
    print(f"\nIssues Found: {len(issues)}")
    
    if issues:
        print("\n[EPG Issues]")
        print("-" * 60)
        for item in issues:
            print(f"  [{item['tenant']:15}] {item['epg']:20} - {item['issue']}")
    else:
        print("\nAll EPGs are properly configured.")


def print_security_issues(risky_contracts, risky_filters):
    """
    보안 정책 검증 결과 출력
    """
    print("\n" + "=" * 60)
    print("Security Policy Check")
    print("=" * 60)
    
    total_risks = len(risky_contracts) + len(risky_filters)
    print(f"\nSecurity Risks Found: {total_risks}")
    
    if risky_contracts:
        print("\n[Risky Contracts] - Review Recommended")
        print("-" * 60)
        for item in risky_contracts:
            print(f"  [{item['tenant']:15}] {item['name']:25} - {item['risk']}")
    
    if risky_filters:
        print("\n[Risky Filters] - Review Recommended")
        print("-" * 60)
        for item in risky_filters:
            print(f"  [{item['tenant']:15}] {item['name']:25} - {item['risk']}")
    
    if total_risks == 0:
        print("\nNo obvious security risks detected.")
    else:
        print(f"\n※ {total_risks} potential security issue(s) found.")
        print("  Please review the above items for compliance.")


def print_summary(tenants, epgs, contracts, naming_issues, epg_issues, security_risks):
    """
    전체 요약 리포트 출력
    """
    print("\n" + "=" * 60)
    print("Policy Check Summary")
    print("=" * 60)
    print(f"\n  Tenants:         {len(tenants)}")
    print(f"  EPGs:            {len(epgs)}")
    print(f"  Contracts:       {len(contracts)}")
    print(f"  Naming Issues:   {naming_issues}")
    print(f"  EPG Issues:      {epg_issues}")
    print(f"  Security Risks:  {security_risks}")
    print("\n" + "=" * 60)


# ============================================
# 메인 실행부
# ============================================
if __name__ == "__main__":
    # 설정 파일 로드
    config = load_config()
    
    # 검증 규칙 로드
    rules = load_rules()
    
    # 세션 생성
    session = requests.Session()
    
    # 로그인 시도
    if login(session, config):
        print("Login Success\n")
        
        # 데이터 조회
        tenants = get_tenants(session, config)
        epgs = get_epgs(session, config)
        contracts = get_contracts(session, config)
        filters = get_filters(session, config)
        
        # 1. Tenant 목록 출력
        print_tenant_list(tenants)
        
        # 2. 네이밍 규칙 검증
        tenant_naming_issues = check_tenant_naming(tenants, rules)
        epg_naming_issues = check_epg_naming(epgs, rules)
        print_naming_issues(tenant_naming_issues, epg_naming_issues)
        
        # 3. EPG 상태 검증
        epg_health_issues = check_epg_health(epgs, rules)
        print_epg_health(epg_health_issues)
        
        # 4. 보안 정책 검증
        risky_contracts, risky_filters = check_security_policy(contracts, filters, rules)
        print_security_issues(risky_contracts, risky_filters)
        
        # 5. 전체 요약
        total_naming = len(tenant_naming_issues) + len(epg_naming_issues)
        total_security = len(risky_contracts) + len(risky_filters)
        print_summary(tenants, epgs, contracts, total_naming, len(epg_health_issues), total_security)
    else:
        print("Login Failed")
