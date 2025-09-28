#!/usr/bin/env python3
"""
Security Analyzer for Spring Boot Applications
Implements advanced security check identification logic including SQL injection,
permission verification, and other security vulnerabilities
"""

import re
import json
import logging
from typing import Dict, List, Any, Optional, Set
from pathlib import Path
from dataclasses import dataclass
from enum import Enum

class VulnerabilityType(Enum):
    SQL_INJECTION = "sql_injection"
    XSS = "xss"
    CSRF = "csrf"
    AUTHENTICATION_BYPASS = "authentication_bypass"
    AUTHORIZATION_BYPASS = "authorization_bypass"
    INPUT_VALIDATION = "input_validation"
    SENSITIVE_DATA_EXPOSURE = "sensitive_data_exposure"
    INSECURE_DESERIALIZATION = "insecure_deserialization"
    BUSINESS_LOGIC_FLAW = "business_logic_flaw"

class Severity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

@dataclass
class Vulnerability:
    type: VulnerabilityType
    severity: Severity
    title: str
    description: str
    location: Dict[str, Any]
    evidence: List[str]
    recommendation: str
    cwe_id: Optional[str] = None
    owasp_category: Optional[str] = None

@dataclass
class SecurityCheck:
    check_type: str
    location: Dict[str, Any]
    implementation: str
    effectiveness: str  # "strong", "weak", "none"

class SecurityAnalyzer:
    def __init__(self):
        self.logger = logging.getLogger(__name__)
        
        # Security annotation patterns
        self.auth_annotations = {
            '@PreAuthorize', '@PostAuthorize', '@Secured', '@RolesAllowed',
            '@EnableGlobalMethodSecurity', '@EnableWebSecurity'
        }
        
        self.validation_annotations = {
            '@Valid', '@Validated', '@NotNull', '@NotEmpty', '@NotBlank',
            '@Size', '@Min', '@Max', '@Pattern', '@Email', '@DecimalMin', '@DecimalMax'
        }
        
        # SQL injection patterns
        self.sql_injection_patterns = [
            r'String\s+sql\s*=\s*["\'].*\+.*["\']',  # String concatenation
            r'createQuery\s*\(\s*["\'].*\+.*["\']',  # HQL/JPQL concatenation
            r'createNativeQuery\s*\(\s*["\'].*\+.*["\']',  # Native query concatenation
            r'jdbcTemplate\.query\s*\(\s*["\'].*\+.*["\']',  # JDBC template concatenation
            r'Statement\.executeQuery\s*\(\s*["\'].*\+.*["\']',  # Direct JDBC concatenation
        ]
        
        # XSS patterns
        self.xss_patterns = [
            r'response\.getWriter\(\)\.write\s*\(\s*.*request\.getParameter',
            r'out\.print\s*\(\s*.*request\.getParameter',
            r'innerHTML\s*=\s*.*',
            r'document\.write\s*\(\s*.*\)',
        ]
        
        # Sensitive data patterns
        self.sensitive_data_patterns = [
            r'password\s*=\s*["\'][^"\']*["\']',
            r'secret\s*=\s*["\'][^"\']*["\']',
            r'token\s*=\s*["\'][^"\']*["\']',
            r'api[_-]?key\s*=\s*["\'][^"\']*["\']',
        ]
        
        # Business logic patterns
        self.business_logic_patterns = {
            'payment': [
                r'payment', r'pay', r'charge', r'billing', r'invoice',
                r'transaction', r'money', r'amount', r'price', r'cost'
            ],
            'order': [
                r'order', r'purchase', r'buy', r'cart', r'checkout'
            ],
            'user_management': [
                r'user', r'account', r'profile', r'register', r'login',
                r'signup', r'authentication', r'authorization'
            ],
            'admin': [
                r'admin', r'manage', r'delete', r'remove', r'modify',
                r'update', r'create', r'add'
            ]
        }
    
    def analyze_sql_injection(self, code_content: str, file_path: str) -> List[Vulnerability]:
        """
        Analyze code for SQL injection vulnerabilities
        
        Args:
            code_content: Source code content
            file_path: Path to the source file
            
        Returns:
            List of SQL injection vulnerabilities found
        """
        vulnerabilities = []
        lines = code_content.split('\n')
        
        for i, line in enumerate(lines, 1):
            for pattern in self.sql_injection_patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    # Check if it's properly parameterized
                    if self._is_parameterized_query(line):
                        continue
                    
                    vuln = Vulnerability(
                        type=VulnerabilityType.SQL_INJECTION,
                        severity=Severity.HIGH,
                        title="Potential SQL Injection",
                        description="SQL query constructed using string concatenation, which may be vulnerable to SQL injection attacks.",
                        location={
                            "file_path": file_path,
                            "line_number": i,
                            "code_snippet": line.strip()
                        },
                        evidence=[line.strip()],
                        recommendation="Use parameterized queries or prepared statements instead of string concatenation.",
                        cwe_id="CWE-89",
                        owasp_category="A03:2021 – Injection"
                    )
                    vulnerabilities.append(vuln)
        
        return vulnerabilities
    
    def analyze_xss_vulnerabilities(self, code_content: str, file_path: str) -> List[Vulnerability]:
        """
        Analyze code for XSS vulnerabilities
        
        Args:
            code_content: Source code content
            file_path: Path to the source file
            
        Returns:
            List of XSS vulnerabilities found
        """
        vulnerabilities = []
        lines = code_content.split('\n')
        
        for i, line in enumerate(lines, 1):
            for pattern in self.xss_patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    # Check if output is properly escaped
                    if self._is_output_escaped(line):
                        continue
                    
                    vuln = Vulnerability(
                        type=VulnerabilityType.XSS,
                        severity=Severity.MEDIUM,
                        title="Potential Cross-Site Scripting (XSS)",
                        description="User input is directly output without proper escaping, which may lead to XSS attacks.",
                        location={
                            "file_path": file_path,
                            "line_number": i,
                            "code_snippet": line.strip()
                        },
                        evidence=[line.strip()],
                        recommendation="Properly escape or sanitize user input before output.",
                        cwe_id="CWE-79",
                        owasp_category="A03:2021 – Injection"
                    )
                    vulnerabilities.append(vuln)
        
        return vulnerabilities
    
    def analyze_authentication_bypass(self, code_content: str, file_path: str) -> List[Vulnerability]:
        """
        Analyze code for authentication bypass vulnerabilities
        
        Args:
            code_content: Source code content
            file_path: Path to the source file
            
        Returns:
            List of authentication bypass vulnerabilities found
        """
        vulnerabilities = []
        lines = code_content.split('\n')
        
        # Look for endpoints without authentication
        has_auth_annotation = any(annotation in code_content for annotation in self.auth_annotations)
        has_request_mapping = '@RequestMapping' in code_content or any(
            mapping in code_content for mapping in ['@GetMapping', '@PostMapping', '@PutMapping', '@DeleteMapping']
        )
        
        if has_request_mapping and not has_auth_annotation:
            # Check if it's a public endpoint that should be protected
            if self._should_be_protected(code_content):
                vuln = Vulnerability(
                    type=VulnerabilityType.AUTHENTICATION_BYPASS,
                    severity=Severity.HIGH,
                    title="Missing Authentication",
                    description="API endpoint lacks authentication controls and may expose sensitive functionality.",
                    location={
                        "file_path": file_path,
                        "line_number": 1,
                        "code_snippet": "Controller class"
                    },
                    evidence=["No authentication annotations found"],
                    recommendation="Add appropriate authentication annotations like @PreAuthorize or @Secured.",
                    cwe_id="CWE-306",
                    owasp_category="A07:2021 – Identification and Authentication Failures"
                )
                vulnerabilities.append(vuln)
        
        return vulnerabilities
    
    def analyze_input_validation(self, code_content: str, file_path: str) -> List[Vulnerability]:
        """
        Analyze code for input validation issues
        
        Args:
            code_content: Source code content
            file_path: Path to the source file
            
        Returns:
            List of input validation vulnerabilities found
        """
        vulnerabilities = []
        lines = code_content.split('\n')
        
        # Look for request parameters without validation
        for i, line in enumerate(lines, 1):
            if '@RequestParam' in line or '@PathVariable' in line or '@RequestBody' in line:
                # Check if validation annotations are present
                has_validation = any(annotation in line for annotation in self.validation_annotations)
                
                if not has_validation:
                    # Check surrounding lines for validation
                    context_lines = lines[max(0, i-3):min(len(lines), i+2)]
                    context = '\n'.join(context_lines)
                    has_context_validation = any(annotation in context for annotation in self.validation_annotations)
                    
                    if not has_context_validation:
                        vuln = Vulnerability(
                            type=VulnerabilityType.INPUT_VALIDATION,
                            severity=Severity.MEDIUM,
                            title="Missing Input Validation",
                            description="Request parameter lacks validation annotations, which may lead to invalid data processing.",
                            location={
                                "file_path": file_path,
                                "line_number": i,
                                "code_snippet": line.strip()
                            },
                            evidence=[line.strip()],
                            recommendation="Add appropriate validation annotations like @Valid, @NotNull, @Size, etc.",
                            cwe_id="CWE-20",
                            owasp_category="A03:2021 – Injection"
                        )
                        vulnerabilities.append(vuln)
        
        return vulnerabilities
    
    def analyze_sensitive_data_exposure(self, code_content: str, file_path: str) -> List[Vulnerability]:
        """
        Analyze code for sensitive data exposure
        
        Args:
            code_content: Source code content
            file_path: Path to the source file
            
        Returns:
            List of sensitive data exposure vulnerabilities found
        """
        vulnerabilities = []
        lines = code_content.split('\n')
        
        for i, line in enumerate(lines, 1):
            for pattern in self.sensitive_data_patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    vuln = Vulnerability(
                        type=VulnerabilityType.SENSITIVE_DATA_EXPOSURE,
                        severity=Severity.HIGH,
                        title="Hardcoded Sensitive Data",
                        description="Sensitive information like passwords, secrets, or API keys are hardcoded in the source code.",
                        location={
                            "file_path": file_path,
                            "line_number": i,
                            "code_snippet": line.strip()
                        },
                        evidence=[line.strip()],
                        recommendation="Move sensitive data to environment variables or secure configuration files.",
                        cwe_id="CWE-798",
                        owasp_category="A02:2021 – Cryptographic Failures"
                    )
                    vulnerabilities.append(vuln)
        
        return vulnerabilities
    
    def analyze_business_logic_flaws(self, code_content: str, file_path: str) -> List[Vulnerability]:
        """
        Analyze code for business logic flaws
        
        Args:
            code_content: Source code content
            file_path: Path to the source file
            
        Returns:
            List of business logic vulnerabilities found
        """
        vulnerabilities = []
        
        # Check for critical business operations without proper checks
        for category, patterns in self.business_logic_patterns.items():
            for pattern in patterns:
                if re.search(pattern, code_content, re.IGNORECASE):
                    # Check if there are proper business logic validations
                    if not self._has_business_logic_validation(code_content, category):
                        vuln = Vulnerability(
                            type=VulnerabilityType.BUSINESS_LOGIC_FLAW,
                            severity=Severity.MEDIUM,
                            title=f"Potential Business Logic Flaw in {category.title()}",
                            description=f"Critical {category} operation may lack proper business logic validation.",
                            location={
                                "file_path": file_path,
                                "line_number": 1,
                                "code_snippet": f"{category} operation detected"
                            },
                            evidence=[f"Pattern '{pattern}' found in code"],
                            recommendation=f"Implement proper validation and authorization for {category} operations.",
                            cwe_id="CWE-840",
                            owasp_category="A04:2021 – Insecure Design"
                        )
                        vulnerabilities.append(vuln)
                        break  # Only report once per category
        
        return vulnerabilities
    
    def identify_security_checks(self, code_content: str, file_path: str) -> List[SecurityCheck]:
        """
        Identify existing security checks in the code
        
        Args:
            code_content: Source code content
            file_path: Path to the source file
            
        Returns:
            List of security checks found
        """
        security_checks = []
        lines = code_content.split('\n')
        
        # Authentication checks
        for i, line in enumerate(lines, 1):
            for annotation in self.auth_annotations:
                if annotation in line:
                    effectiveness = self._evaluate_auth_effectiveness(line)
                    check = SecurityCheck(
                        check_type="authentication",
                        location={
                            "file_path": file_path,
                            "line_number": i,
                            "code_snippet": line.strip()
                        },
                        implementation=annotation,
                        effectiveness=effectiveness
                    )
                    security_checks.append(check)
        
        # Validation checks
        for i, line in enumerate(lines, 1):
            for annotation in self.validation_annotations:
                if annotation in line:
                    effectiveness = self._evaluate_validation_effectiveness(line)
                    check = SecurityCheck(
                        check_type="input_validation",
                        location={
                            "file_path": file_path,
                            "line_number": i,
                            "code_snippet": line.strip()
                        },
                        implementation=annotation,
                        effectiveness=effectiveness
                    )
                    security_checks.append(check)
        
        return security_checks
    
    def _is_parameterized_query(self, line: str) -> bool:
        """Check if a SQL query line uses parameterized queries"""
        parameterized_indicators = ['?', ':param', '#{', '${', 'PreparedStatement', 'NamedParameterJdbcTemplate']
        return any(indicator in line for indicator in parameterized_indicators)
    
    def _is_output_escaped(self, line: str) -> bool:
        """Check if output is properly escaped"""
        escape_indicators = ['HtmlUtils.htmlEscape', 'StringEscapeUtils', '@ResponseBody', 'ResponseEntity']
        return any(indicator in line for indicator in escape_indicators)
    
    def _should_be_protected(self, code_content: str) -> bool:
        """Determine if an endpoint should be protected based on its functionality"""
        sensitive_operations = ['delete', 'update', 'create', 'admin', 'manage', 'payment', 'order']
        return any(op in code_content.lower() for op in sensitive_operations)
    
    def _has_business_logic_validation(self, code_content: str, category: str) -> bool:
        """Check if business logic validation is present for a category"""
        validation_indicators = ['if', 'validate', 'check', 'verify', 'assert', 'throw', 'exception']
        return any(indicator in code_content.lower() for indicator in validation_indicators)
    
    def _evaluate_auth_effectiveness(self, line: str) -> str:
        """Evaluate the effectiveness of authentication implementation"""
        if '@PreAuthorize' in line and ('hasRole' in line or 'hasAuthority' in line):
            return "strong"
        elif any(annotation in line for annotation in ['@Secured', '@RolesAllowed']):
            return "medium"
        else:
            return "weak"
    
    def _evaluate_validation_effectiveness(self, line: str) -> str:
        """Evaluate the effectiveness of validation implementation"""
        strong_validators = ['@Valid', '@Validated', '@Pattern', '@Size']
        if any(validator in line for validator in strong_validators):
            return "strong"
        elif any(validator in line for validator in ['@NotNull', '@NotEmpty']):
            return "medium"
        else:
            return "weak"
    
    def analyze_file(self, file_path: str) -> Dict[str, Any]:
        """
        Perform comprehensive security analysis on a single file
        
        Args:
            file_path: Path to the file to analyze
            
        Returns:
            Dictionary containing all analysis results
        """
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                code_content = f.read()
        except Exception as e:
            self.logger.error(f"Error reading file {file_path}: {str(e)}")
            return {}
        
        # Run all analyses
        vulnerabilities = []
        vulnerabilities.extend(self.analyze_sql_injection(code_content, file_path))
        vulnerabilities.extend(self.analyze_xss_vulnerabilities(code_content, file_path))
        vulnerabilities.extend(self.analyze_authentication_bypass(code_content, file_path))
        vulnerabilities.extend(self.analyze_input_validation(code_content, file_path))
        vulnerabilities.extend(self.analyze_sensitive_data_exposure(code_content, file_path))
        vulnerabilities.extend(self.analyze_business_logic_flaws(code_content, file_path))
        
        security_checks = self.identify_security_checks(code_content, file_path)
        
        return {
            "file_path": file_path,
            "vulnerabilities": [self._vulnerability_to_dict(v) for v in vulnerabilities],
            "security_checks": [self._security_check_to_dict(s) for s in security_checks],
            "analysis_summary": {
                "total_vulnerabilities": len(vulnerabilities),
                "vulnerability_breakdown": self._get_vulnerability_breakdown(vulnerabilities),
                "security_checks_count": len(security_checks)
            }
        }
    
    def _vulnerability_to_dict(self, vuln: Vulnerability) -> Dict[str, Any]:
        """Convert Vulnerability object to dictionary"""
        return {
            "type": vuln.type.value,
            "severity": vuln.severity.value,
            "title": vuln.title,
            "description": vuln.description,
            "location": vuln.location,
            "evidence": vuln.evidence,
            "recommendation": vuln.recommendation,
            "cwe_id": vuln.cwe_id,
            "owasp_category": vuln.owasp_category
        }
    
    def _security_check_to_dict(self, check: SecurityCheck) -> Dict[str, Any]:
        """Convert SecurityCheck object to dictionary"""
        return {
            "check_type": check.check_type,
            "location": check.location,
            "implementation": check.implementation,
            "effectiveness": check.effectiveness
        }
    
    def _get_vulnerability_breakdown(self, vulnerabilities: List[Vulnerability]) -> Dict[str, int]:
        """Get breakdown of vulnerabilities by severity"""
        breakdown = {severity.value: 0 for severity in Severity}
        for vuln in vulnerabilities:
            breakdown[vuln.severity.value] += 1
        return breakdown

def main():
    """
    Main entry point for security analysis
    """
    import argparse
    
    parser = argparse.ArgumentParser(description="Security Analyzer for Spring Boot Applications")
    parser.add_argument("file_path", help="Path to the Java file to analyze")
    parser.add_argument("--output", "-o", help="Output file for analysis results")
    
    args = parser.parse_args()
    
    analyzer = SecurityAnalyzer()
    results = analyzer.analyze_file(args.file_path)
    
    if args.output:
        with open(args.output, 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=2, ensure_ascii=False)
        print(f"Analysis results saved to: {args.output}")
    else:
        print(json.dumps(results, indent=2, ensure_ascii=False))

if __name__ == "__main__":
    main()