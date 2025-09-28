#!/usr/bin/env python3
"""
One-Click API Security Analysis Pipeline
Integrates CodeQL analysis, security checks, and report generation into a single automated workflow
"""

import os
import sys
import json
import logging
import argparse
import datetime
import subprocess
from pathlib import Path
from typing import Dict, List, Any, Optional
import shutil

# Add the scripts directory to Python path
sys.path.append(str(Path(__file__).parent))

from codeql_analyzer import CodeQLAnalyzer
from security_analyzer import SecurityAnalyzer

class OneClickAnalyzer:
    def __init__(self, project_path: str, codeql_path: str = "codeql", output_dir: str = "reports"):
        """
        Initialize the one-click analyzer
        
        Args:
            project_path: Path to the project to analyze
            codeql_path: Path to CodeQL CLI executable
            output_dir: Directory to store analysis reports
        """
        self.project_path = Path(project_path).resolve()
        self.codeql_path = codeql_path
        self.output_dir = Path(output_dir).resolve()
        self.analysis_dir = Path(__file__).parent.parent
        
        # Create output directory
        self.output_dir.mkdir(parents=True, exist_ok=True)
        
        # Setup logging
        log_file = self.output_dir / f"analysis_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler(log_file),
                logging.StreamHandler()
            ]
        )
        self.logger = logging.getLogger(__name__)
        
        # Initialize analyzers
        self.codeql_analyzer = CodeQLAnalyzer(project_path, codeql_path, str(self.output_dir))
        self.security_analyzer = SecurityAnalyzer()
        
        self.logger.info(f"Initialized One-Click Analyzer for project: {self.project_path}")
        self.logger.info(f"Output directory: {self.output_dir}")
        self.logger.info(f"Log file: {log_file}")
    
    def check_prerequisites(self) -> bool:
        """
        Check if all prerequisites are met
        
        Returns:
            bool: True if all prerequisites are met, False otherwise
        """
        self.logger.info("Checking prerequisites...")
        
        # Check if project path exists
        if not self.project_path.exists():
            self.logger.error(f"Project path does not exist: {self.project_path}")
            return False
        
        # Check if CodeQL is available
        try:
            result = subprocess.run([self.codeql_path, "version"], capture_output=True, text=True)
            if result.returncode != 0:
                self.logger.error(f"CodeQL CLI not found or not working: {self.codeql_path}")
                return False
            else:
                version = result.stdout.strip().split('\n')[0]
                self.logger.info(f"CodeQL version: {version}")
        except Exception as e:
            self.logger.error(f"Error checking CodeQL: {str(e)}")
            return False
        
        # Check if query files exist
        queries_dir = self.analysis_dir / "queries"
        required_queries = [
            "api_endpoints.ql",
            "execution_paths.ql",
            "security_checks.ql",
            "sql_injection.ql",
            "business_logic.ql"
        ]
        
        for query in required_queries:
            query_path = queries_dir / query
            if not query_path.exists():
                self.logger.error(f"Required query file not found: {query_path}")
                return False
        
        self.logger.info("All prerequisites met")
        return True
    
    def find_java_files(self) -> List[str]:
        """
        Find all Java files in the project
        
        Returns:
            List of Java file paths
        """
        java_files = []
        for root, dirs, files in os.walk(self.project_path):
            # Skip test directories and target directories
            dirs[:] = [d for d in dirs if d not in ['target', 'test', 'tests', '.git', 'node_modules']]
            
            for file in files:
                if file.endswith('.java'):
                    java_files.append(os.path.join(root, file))
        
        self.logger.info(f"Found {len(java_files)} Java files")
        return java_files
    
    def run_static_security_analysis(self, java_files: List[str]) -> Dict[str, Any]:
        """
        Run static security analysis on Java files
        
        Args:
            java_files: List of Java file paths
            
        Returns:
            Combined security analysis results
        """
        self.logger.info("Running static security analysis...")
        
        all_vulnerabilities = []
        all_security_checks = []
        file_results = {}
        
        for file_path in java_files:
            try:
                self.logger.debug(f"Analyzing file: {file_path}")
                results = self.security_analyzer.analyze_file(file_path)
                
                if results:
                    file_results[file_path] = results
                    all_vulnerabilities.extend(results.get('vulnerabilities', []))
                    all_security_checks.extend(results.get('security_checks', []))
                    
            except Exception as e:
                self.logger.error(f"Error analyzing file {file_path}: {str(e)}")
        
        # Generate summary
        vulnerability_breakdown = {}
        for vuln in all_vulnerabilities:
            severity = vuln.get('severity', 'unknown')
            vulnerability_breakdown[severity] = vulnerability_breakdown.get(severity, 0) + 1
        
        security_check_breakdown = {}
        for check in all_security_checks:
            check_type = check.get('check_type', 'unknown')
            security_check_breakdown[check_type] = security_check_breakdown.get(check_type, 0) + 1
        
        return {
            "file_results": file_results,
            "summary": {
                "total_files_analyzed": len(file_results),
                "total_vulnerabilities": len(all_vulnerabilities),
                "vulnerability_breakdown": vulnerability_breakdown,
                "total_security_checks": len(all_security_checks),
                "security_check_breakdown": security_check_breakdown
            },
            "all_vulnerabilities": all_vulnerabilities,
            "all_security_checks": all_security_checks
        }
    
    def merge_analysis_results(self, codeql_results: Dict[str, Any], static_results: Dict[str, Any]) -> Dict[str, Any]:
        """
        Merge CodeQL and static analysis results
        
        Args:
            codeql_results: Results from CodeQL analysis
            static_results: Results from static security analysis
            
        Returns:
            Merged analysis results
        """
        self.logger.info("Merging analysis results...")
        
        # Start with CodeQL results as base
        merged_results = codeql_results.copy()
        
        # Enhance APIs with static analysis findings
        for api in merged_results.get('apis', []):
            api_file = api.get('endpoint', {}).get('file_location', {}).get('file_path', '')
            
            # Find corresponding static analysis results
            if api_file in static_results.get('file_results', {}):
                file_analysis = static_results['file_results'][api_file]
                
                # Add vulnerabilities to the API
                existing_vulns = api.get('security_analysis', {}).get('vulnerabilities', [])
                static_vulns = file_analysis.get('vulnerabilities', [])
                
                # Merge vulnerabilities (avoid duplicates)
                all_vulns = existing_vulns + static_vulns
                api.setdefault('security_analysis', {})['vulnerabilities'] = all_vulns
                
                # Add security checks information
                security_checks = file_analysis.get('security_checks', [])
                api['security_analysis']['security_checks'] = security_checks
                
                # Update security flags based on static analysis
                auth_checks = [c for c in security_checks if c.get('check_type') == 'authentication']
                validation_checks = [c for c in security_checks if c.get('check_type') == 'input_validation']
                
                if auth_checks:
                    api['security_analysis']['authentication']['required'] = True
                    api['security_analysis']['authentication']['mechanism'] = 'annotation_based'
                
                if validation_checks:
                    api['security_analysis']['input_validation']['validated'] = True
        
        # Update summary with combined statistics
        static_summary = static_results.get('summary', {})
        codeql_summary = merged_results.get('summary', {})
        
        # Combine vulnerability counts
        total_vulns = (codeql_summary.get('total_vulnerabilities', 0) + 
                      static_summary.get('total_vulnerabilities', 0))
        
        merged_results['summary']['total_vulnerabilities'] = total_vulns
        merged_results['summary']['static_analysis'] = static_summary
        
        # Add overall security score
        merged_results['summary']['security_score'] = self._calculate_security_score(merged_results)
        
        return merged_results
    
    def _calculate_security_score(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """
        Calculate overall security score based on analysis results
        
        Args:
            results: Merged analysis results
            
        Returns:
            Security score information
        """
        total_apis = len(results.get('apis', []))
        if total_apis == 0:
            return {"score": 0, "grade": "N/A", "details": "No APIs found"}
        
        # Count APIs with security issues
        apis_with_vulns = 0
        apis_with_auth = 0
        apis_with_validation = 0
        total_critical_vulns = 0
        total_high_vulns = 0
        
        for api in results.get('apis', []):
            vulns = api.get('security_analysis', {}).get('vulnerabilities', [])
            if vulns:
                apis_with_vulns += 1
            
            # Count vulnerability severities
            for vuln in vulns:
                if vuln.get('severity') == 'critical':
                    total_critical_vulns += 1
                elif vuln.get('severity') == 'high':
                    total_high_vulns += 1
            
            # Check security controls
            if api.get('security_analysis', {}).get('authentication', {}).get('required', False):
                apis_with_auth += 1
            
            if api.get('security_analysis', {}).get('input_validation', {}).get('validated', False):
                apis_with_validation += 1
        
        # Calculate score (0-100)
        score = 100
        
        # Deduct points for vulnerabilities
        score -= total_critical_vulns * 20  # 20 points per critical
        score -= total_high_vulns * 10      # 10 points per high
        
        # Deduct points for missing security controls
        auth_coverage = apis_with_auth / total_apis
        validation_coverage = apis_with_validation / total_apis
        
        score -= (1 - auth_coverage) * 30   # Up to 30 points for auth coverage
        score -= (1 - validation_coverage) * 20  # Up to 20 points for validation coverage
        
        score = max(0, score)  # Ensure score doesn't go below 0
        
        # Determine grade
        if score >= 90:
            grade = "A"
        elif score >= 80:
            grade = "B"
        elif score >= 70:
            grade = "C"
        elif score >= 60:
            grade = "D"
        else:
            grade = "F"
        
        return {
            "score": round(score, 1),
            "grade": grade,
            "details": {
                "total_apis": total_apis,
                "apis_with_vulnerabilities": apis_with_vulns,
                "authentication_coverage": round(auth_coverage * 100, 1),
                "validation_coverage": round(validation_coverage * 100, 1),
                "critical_vulnerabilities": total_critical_vulns,
                "high_vulnerabilities": total_high_vulns
            }
        }
    
    def generate_executive_summary(self, results: Dict[str, Any]) -> str:
        """
        Generate executive summary report
        
        Args:
            results: Analysis results
            
        Returns:
            Executive summary as string
        """
        summary = results.get('summary', {})
        security_score = summary.get('security_score', {})
        
        report = f"""
# API Security Analysis Executive Summary

## Project: {self.project_path.name}
## Analysis Date: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

## Overall Security Score: {security_score.get('score', 'N/A')}/100 (Grade: {security_score.get('grade', 'N/A')})

## Key Findings:
- **Total APIs Analyzed**: {summary.get('total_apis', 0)}
- **Total Vulnerabilities Found**: {summary.get('total_vulnerabilities', 0)}
- **APIs with Security Issues**: {security_score.get('details', {}).get('apis_with_vulnerabilities', 0)}

## Security Coverage:
- **Authentication Coverage**: {security_score.get('details', {}).get('authentication_coverage', 0)}%
- **Input Validation Coverage**: {security_score.get('details', {}).get('validation_coverage', 0)}%

## Critical Issues:
- **Critical Vulnerabilities**: {security_score.get('details', {}).get('critical_vulnerabilities', 0)}
- **High Severity Vulnerabilities**: {security_score.get('details', {}).get('high_vulnerabilities', 0)}

## Recommendations:
1. Address all critical and high severity vulnerabilities immediately
2. Implement authentication for all sensitive endpoints
3. Add input validation to prevent injection attacks
4. Use parameterized queries to prevent SQL injection
5. Implement proper authorization checks
6. Add rate limiting to prevent abuse

## Next Steps:
1. Review detailed API reports for specific vulnerabilities
2. Prioritize fixes based on severity and business impact
3. Implement security controls for unprotected endpoints
4. Conduct regular security assessments
"""
        return report
    
    def run_full_analysis(self) -> Dict[str, Any]:
        """
        Run the complete analysis pipeline
        
        Returns:
            Complete analysis results
        """
        start_time = datetime.datetime.now()
        self.logger.info("=" * 60)
        self.logger.info("Starting One-Click API Security Analysis Pipeline")
        self.logger.info("=" * 60)
        
        try:
            # Step 1: Check prerequisites
            if not self.check_prerequisites():
                raise Exception("Prerequisites check failed")
            
            # Step 2: Find Java files for static analysis
            java_files = self.find_java_files()
            
            # Step 3: Run static security analysis
            static_results = self.run_static_security_analysis(java_files)
            
            # Step 4: Run CodeQL analysis
            self.logger.info("Running CodeQL analysis...")
            codeql_results = self.codeql_analyzer.run_full_analysis()
            
            # Step 5: Merge results
            merged_results = self.merge_analysis_results(codeql_results, static_results)
            
            # Step 6: Generate reports
            end_time = datetime.datetime.now()
            duration = str(end_time - start_time)
            
            # Update metadata
            merged_results['metadata']['analysis_duration'] = duration
            merged_results['metadata']['analysis_type'] = 'full_pipeline'
            merged_results['metadata']['static_analysis_files'] = len(java_files)
            
            # Save detailed report
            timestamp = start_time.strftime('%Y%m%d_%H%M%S')
            detailed_report_file = self.output_dir / f"detailed_analysis_report_{timestamp}.json"
            with open(detailed_report_file, 'w', encoding='utf-8') as f:
                json.dump(merged_results, f, indent=2, ensure_ascii=False)
            
            # Generate and save executive summary
            executive_summary = self.generate_executive_summary(merged_results)
            summary_file = self.output_dir / f"executive_summary_{timestamp}.md"
            with open(summary_file, 'w', encoding='utf-8') as f:
                f.write(executive_summary)
            
            # Generate per-API reports
            api_reports_dir = self.output_dir / "api_reports"
            api_reports_dir.mkdir(exist_ok=True)
            
            for api in merged_results.get('apis', []):
                api_id = api.get('api_id', 'unknown')
                api_report_file = api_reports_dir / f"{api_id}_{timestamp}.json"
                with open(api_report_file, 'w', encoding='utf-8') as f:
                    json.dump(api, f, indent=2, ensure_ascii=False)
            
            self.logger.info("=" * 60)
            self.logger.info("Analysis Pipeline Completed Successfully!")
            self.logger.info(f"Analysis Duration: {duration}")
            self.logger.info(f"Detailed Report: {detailed_report_file}")
            self.logger.info(f"Executive Summary: {summary_file}")
            self.logger.info(f"Per-API Reports: {api_reports_dir}")
            self.logger.info(f"Security Score: {merged_results.get('summary', {}).get('security_score', {}).get('score', 'N/A')}/100")
            self.logger.info("=" * 60)
            
            return merged_results
            
        except Exception as e:
            self.logger.error(f"Analysis pipeline failed: {str(e)}")
            raise

def main():
    """
    Main entry point for one-click analysis
    """
    parser = argparse.ArgumentParser(description="One-Click API Security Analysis Pipeline")
    parser.add_argument("project_path", help="Path to the project to analyze")
    parser.add_argument("--codeql-path", default="codeql", help="Path to CodeQL CLI executable")
    parser.add_argument("--output-dir", default="reports", help="Output directory for reports")
    parser.add_argument("--check-only", action="store_true", help="Only check prerequisites")
    
    args = parser.parse_args()
    
    analyzer = OneClickAnalyzer(args.project_path, args.codeql_path, args.output_dir)
    
    try:
        if args.check_only:
            if analyzer.check_prerequisites():
                print("✅ All prerequisites are met. Ready to run analysis.")
                return 0
            else:
                print("❌ Prerequisites check failed. Please fix the issues above.")
                return 1
        else:
            results = analyzer.run_full_analysis()
            security_score = results.get('summary', {}).get('security_score', {})
            print(f"\n🎯 Analysis completed! Security Score: {security_score.get('score', 'N/A')}/100 (Grade: {security_score.get('grade', 'N/A')})")
            return 0
    except Exception as e:
        print(f"❌ Analysis failed: {str(e)}")
        return 1

if __name__ == "__main__":
    exit(main())