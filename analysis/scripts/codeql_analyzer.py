#!/usr/bin/env python3
"""
CodeQL Analyzer for Spring Boot API Security Analysis
Automates the execution of CodeQL queries and generates structured JSON reports
"""

import os
import json
import subprocess
import logging
import argparse
import datetime
from pathlib import Path
from typing import Dict, List, Any, Optional
import csv
import tempfile

class CodeQLAnalyzer:
    def __init__(self, project_path: str, codeql_path: str = "codeql", output_dir: str = "reports"):
        """
        Initialize the CodeQL analyzer
        
        Args:
            project_path: Path to the project to analyze
            codeql_path: Path to CodeQL CLI executable
            output_dir: Directory to store analysis reports
        """
        self.project_path = Path(project_path).resolve()
        self.codeql_path = codeql_path
        self.output_dir = Path(output_dir).resolve()
        self.queries_dir = Path(__file__).parent.parent / "queries"
        self.schema_path = Path(__file__).parent.parent / "schema" / "api_analysis_schema.json"
        
        # Create output directory
        self.output_dir.mkdir(parents=True, exist_ok=True)
        
        # Setup logging
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler(self.output_dir / 'analysis.log'),
                logging.StreamHandler()
            ]
        )
        self.logger = logging.getLogger(__name__)
        
        # Database path
        self.db_path = self.output_dir / "codeql_db"
        
    def create_database(self) -> bool:
        """
        Create CodeQL database for the project
        
        Returns:
            bool: True if successful, False otherwise
        """
        try:
            self.logger.info(f"Creating CodeQL database for project: {self.project_path}")
            
            # Remove existing database if it exists
            if self.db_path.exists():
                import shutil
                shutil.rmtree(self.db_path)
            
            cmd = [
                self.codeql_path, "database", "create",
                str(self.db_path),
                "--language=java",
                f"--source-root={self.project_path}",
                "--overwrite"
            ]
            
            result = subprocess.run(cmd, capture_output=True, text=True, cwd=self.project_path)
            
            if result.returncode == 0:
                self.logger.info("CodeQL database created successfully")
                return True
            else:
                self.logger.error(f"Failed to create CodeQL database: {result.stderr}")
                return False
                
        except Exception as e:
            self.logger.error(f"Error creating CodeQL database: {str(e)}")
            return False
    
    def run_query(self, query_file: str, output_format: str = "csv") -> Optional[str]:
        """
        Run a CodeQL query against the database
        
        Args:
            query_file: Path to the .ql query file
            output_format: Output format (csv, json, sarif)
            
        Returns:
            str: Path to the output file, or None if failed
        """
        try:
            query_path = self.queries_dir / query_file
            if not query_path.exists():
                self.logger.error(f"Query file not found: {query_path}")
                return None
            
            output_file = self.output_dir / f"{query_path.stem}.{output_format}"
            
            cmd = [
                self.codeql_path, "database", "analyze",
                str(self.db_path),
                str(query_path),
                f"--format={output_format}",
                f"--output={output_file}"
            ]
            
            self.logger.info(f"Running query: {query_file}")
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            if result.returncode == 0:
                self.logger.info(f"Query completed successfully: {output_file}")
                return str(output_file)
            else:
                self.logger.error(f"Query failed: {result.stderr}")
                return None
                
        except Exception as e:
            self.logger.error(f"Error running query {query_file}: {str(e)}")
            return None
    
    def parse_csv_results(self, csv_file: str) -> List[Dict[str, Any]]:
        """
        Parse CSV results from CodeQL query
        
        Args:
            csv_file: Path to CSV file
            
        Returns:
            List of dictionaries containing parsed results
        """
        results = []
        try:
            with open(csv_file, 'r', encoding='utf-8') as f:
                reader = csv.DictReader(f)
                for row in reader:
                    results.append(dict(row))
        except Exception as e:
            self.logger.error(f"Error parsing CSV file {csv_file}: {str(e)}")
        
        return results
    
    def analyze_api_endpoints(self) -> List[Dict[str, Any]]:
        """
        Analyze API endpoints using CodeQL
        
        Returns:
            List of API endpoint analysis results
        """
        self.logger.info("Analyzing API endpoints...")
        
        output_file = self.run_query("api_endpoints.ql", "csv")
        if not output_file:
            return []
        
        return self.parse_csv_results(output_file)
    
    def analyze_execution_paths(self) -> List[Dict[str, Any]]:
        """
        Analyze execution paths from API endpoints to database operations
        
        Returns:
            List of execution path analysis results
        """
        self.logger.info("Analyzing execution paths...")
        
        output_file = self.run_query("execution_paths.ql", "csv")
        if not output_file:
            return []
        
        return self.parse_csv_results(output_file)
    
    def analyze_security_checks(self) -> List[Dict[str, Any]]:
        """
        Analyze security checks and validations
        
        Returns:
            List of security check analysis results
        """
        self.logger.info("Analyzing security checks...")
        
        output_file = self.run_query("security_checks.ql", "csv")
        if not output_file:
            return []
        
        return self.parse_csv_results(output_file)
    
    def analyze_sql_injection(self) -> List[Dict[str, Any]]:
        """
        Analyze potential SQL injection vulnerabilities
        
        Returns:
            List of SQL injection analysis results
        """
        self.logger.info("Analyzing SQL injection vulnerabilities...")
        
        output_file = self.run_query("sql_injection.ql", "csv")
        if not output_file:
            return []
        
        return self.parse_csv_results(output_file)
    
    def analyze_business_logic(self) -> List[Dict[str, Any]]:
        """
        Analyze business logic operations
        
        Returns:
            List of business logic analysis results
        """
        self.logger.info("Analyzing business logic...")
        
        output_file = self.run_query("business_logic.ql", "csv")
        if not output_file:
            return []
        
        return self.parse_csv_results(output_file)
    
    def generate_api_report(self, api_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Generate a structured report for a single API endpoint
        
        Args:
            api_data: Combined analysis data for an API endpoint
            
        Returns:
            Structured API report following the schema
        """
        # Extract basic endpoint information
        endpoint_info = api_data.get('endpoint', {})
        
        # Build the API report structure
        api_report = {
            "api_id": f"{endpoint_info.get('controller_class', 'unknown')}_{endpoint_info.get('method_name', 'unknown')}",
            "endpoint": {
                "method": endpoint_info.get('http_method', 'UNKNOWN'),
                "path": endpoint_info.get('path', '/unknown'),
                "controller_class": endpoint_info.get('controller_class', 'Unknown'),
                "method_name": endpoint_info.get('method_name', 'unknown'),
                "file_location": {
                    "file_path": endpoint_info.get('file_path', ''),
                    "line_number": int(endpoint_info.get('line_number', 0))
                }
            },
            "execution_path": {
                "entry_point": {
                    "method_signature": f"{endpoint_info.get('controller_class', '')}.{endpoint_info.get('method_name', '')}",
                    "parameters": []
                },
                "call_chain": api_data.get('call_chain', []),
                "database_operations": api_data.get('database_operations', [])
            },
            "security_analysis": {
                "authentication": {
                    "required": api_data.get('has_auth', False),
                    "mechanism": api_data.get('auth_mechanism', 'none'),
                    "annotations": api_data.get('auth_annotations', [])
                },
                "authorization": {
                    "required": api_data.get('has_authz', False),
                    "roles": api_data.get('required_roles', []),
                    "annotations": api_data.get('authz_annotations', [])
                },
                "input_validation": {
                    "validated": api_data.get('has_validation', False),
                    "validation_annotations": api_data.get('validation_annotations', []),
                    "custom_validation": api_data.get('custom_validations', [])
                },
                "vulnerabilities": api_data.get('vulnerabilities', [])
            },
            "business_logic": {
                "critical_operations": api_data.get('critical_operations', []),
                "data_flow": api_data.get('data_flow', [])
            }
        }
        
        return api_report
    
    def generate_summary(self, apis: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Generate analysis summary
        
        Args:
            apis: List of API analysis results
            
        Returns:
            Summary statistics
        """
        total_vulnerabilities = 0
        vulnerability_breakdown = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        authenticated_apis = 0
        authorized_apis = 0
        validated_apis = 0
        
        for api in apis:
            # Count vulnerabilities
            vulnerabilities = api.get('security_analysis', {}).get('vulnerabilities', [])
            total_vulnerabilities += len(vulnerabilities)
            
            for vuln in vulnerabilities:
                severity = vuln.get('severity', 'info')
                if severity in vulnerability_breakdown:
                    vulnerability_breakdown[severity] += 1
            
            # Count security coverage
            if api.get('security_analysis', {}).get('authentication', {}).get('required', False):
                authenticated_apis += 1
            if api.get('security_analysis', {}).get('authorization', {}).get('required', False):
                authorized_apis += 1
            if api.get('security_analysis', {}).get('input_validation', {}).get('validated', False):
                validated_apis += 1
        
        return {
            "total_vulnerabilities": total_vulnerabilities,
            "vulnerability_breakdown": vulnerability_breakdown,
            "security_coverage": {
                "authenticated_apis": authenticated_apis,
                "authorized_apis": authorized_apis,
                "validated_apis": validated_apis
            },
            "recommendations": [
                "Implement authentication for all sensitive endpoints",
                "Add input validation to prevent injection attacks",
                "Use parameterized queries to prevent SQL injection",
                "Implement proper authorization checks",
                "Add rate limiting to prevent abuse"
            ]
        }
    
    def run_full_analysis(self) -> Dict[str, Any]:
        """
        Run complete analysis pipeline
        
        Returns:
            Complete analysis report
        """
        start_time = datetime.datetime.now()
        self.logger.info("Starting full API security analysis...")
        
        # Create CodeQL database
        if not self.create_database():
            raise Exception("Failed to create CodeQL database")
        
        # Run all analyses
        api_endpoints = self.analyze_api_endpoints()
        execution_paths = self.analyze_execution_paths()
        security_checks = self.analyze_security_checks()
        sql_injections = self.analyze_sql_injection()
        business_logic = self.analyze_business_logic()
        
        # Combine results by API endpoint
        api_data_map = {}
        
        # Process API endpoints
        for endpoint in api_endpoints:
            api_id = f"{endpoint.get('controller_class', 'unknown')}_{endpoint.get('method_name', 'unknown')}"
            api_data_map[api_id] = {
                'endpoint': endpoint,
                'call_chain': [],
                'database_operations': [],
                'vulnerabilities': [],
                'critical_operations': [],
                'has_auth': False,
                'has_authz': False,
                'has_validation': False,
                'auth_annotations': [],
                'authz_annotations': [],
                'validation_annotations': []
            }
        
        # Process execution paths
        for path in execution_paths:
            # Add to relevant API
            # This would need more sophisticated matching logic
            pass
        
        # Process security checks
        for check in security_checks:
            # Add to relevant API
            # This would need more sophisticated matching logic
            pass
        
        # Process SQL injection findings
        for injection in sql_injections:
            # Add as vulnerability to relevant API
            # This would need more sophisticated matching logic
            pass
        
        # Process business logic
        for logic in business_logic:
            # Add to relevant API
            # This would need more sophisticated matching logic
            pass
        
        # Generate API reports
        apis = []
        for api_id, api_data in api_data_map.items():
            apis.append(self.generate_api_report(api_data))
        
        # Generate final report
        end_time = datetime.datetime.now()
        duration = str(end_time - start_time)
        
        report = {
            "metadata": {
                "project_name": self.project_path.name,
                "analysis_timestamp": start_time.isoformat(),
                "codeql_version": self.get_codeql_version(),
                "total_apis": len(apis),
                "analysis_duration": duration
            },
            "apis": apis,
            "summary": self.generate_summary(apis)
        }
        
        # Save report
        report_file = self.output_dir / f"api_analysis_report_{start_time.strftime('%Y%m%d_%H%M%S')}.json"
        with open(report_file, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        
        self.logger.info(f"Analysis completed. Report saved to: {report_file}")
        return report
    
    def get_codeql_version(self) -> str:
        """
        Get CodeQL CLI version
        
        Returns:
            CodeQL version string
        """
        try:
            result = subprocess.run([self.codeql_path, "version"], capture_output=True, text=True)
            if result.returncode == 0:
                return result.stdout.strip().split('\n')[0]
        except Exception:
            pass
        return "unknown"

def main():
    """
    Main entry point for the analyzer
    """
    parser = argparse.ArgumentParser(description="CodeQL API Security Analyzer")
    parser.add_argument("project_path", help="Path to the project to analyze")
    parser.add_argument("--codeql-path", default="codeql", help="Path to CodeQL CLI executable")
    parser.add_argument("--output-dir", default="reports", help="Output directory for reports")
    parser.add_argument("--create-db-only", action="store_true", help="Only create the CodeQL database")
    
    args = parser.parse_args()
    
    analyzer = CodeQLAnalyzer(args.project_path, args.codeql_path, args.output_dir)
    
    try:
        if args.create_db_only:
            analyzer.create_database()
        else:
            analyzer.run_full_analysis()
    except Exception as e:
        logging.error(f"Analysis failed: {str(e)}")
        return 1
    
    return 0

if __name__ == "__main__":
    exit(main())