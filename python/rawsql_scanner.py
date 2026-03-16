import csv
import hashlib
import os
import re
import json
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Dict, List


@dataclass
class RawQueryFinding:
    """Data class to store raw query findings"""
    file_path: str
    line_number: int
    query_type: str  # 'do_raw_query', 'execute', 'raw', 'sqlalchemy_text', etc.
    code_snippet: str
    context_lines: str
    function_name: str
    class_name: str
    complexity: str  # 'Low', 'Medium', 'High'
    risk_level: str  # 'Low', 'Medium', 'High', 'Critical'
    description: str
    suggested_fix: str
    category: str  # 'Database Access', 'Raw SQL', 'Cursor Operation', 'SQLAlchemy Raw SQL'
    priority: str  # 'Low', 'Medium', 'High', 'Critical'
    story_points: int
    unique_id: str
    component: str
    is_incorrect_migration: bool  # True if this is a SQLAlchemy raw SQL (wrong migration)


class RawQueryScanner:
    """Scanner for raw database queries in Python codebase"""

    def __init__(self, base_paths: List[str]):
        self.base_paths = base_paths
        self.findings: List[RawQueryFinding] = []

        # Updated patterns to search for - more precise cursor execute detection
        # Includes SQLAlchemy raw query patterns to detect incorrect migrations
        self.patterns = {
            'do_raw_query': {
                'regex': r'\.do_raw_query\s*\(',
                'description': 'Custom raw query wrapper method',
                'category': 'Database Access',
                'is_incorrect_migration': False
            },
            'cursor_execute': {
                'regex': r'(cursor.*\.execute\s*\(|\.execute\s*\([^)]*[\'"])',
                'description': 'Direct database cursor execute call with SQL',
                'category': 'Cursor Operation',
                'is_incorrect_migration': False
            },
            'raw_query': {
                'regex': r'\.raw\s*\(',
                'description': 'Django ORM raw query method',
                'category': 'Raw SQL',
                'is_incorrect_migration': False
            },
            'call_procedure': {
                'regex': r'\.call_procedure\s*\(',
                'description': 'Database stored procedure call',
                'category': 'Database Access',
                'is_incorrect_migration': False
            },
            # SQLAlchemy raw query patterns - INCORRECT MIGRATION DETECTED
            'sqlalchemy_text': {
                'regex': r'(?<![a-zA-Z_])text\s*\(\s*[\'\"f]',
                'description': 'SQLAlchemy text() with raw SQL - INCORRECT MIGRATION from Django raw query',
                'category': 'SQLAlchemy Raw SQL',
                'is_incorrect_migration': True
            },
            'sqlalchemy_execute_text': {
                'regex': r'(session|engine|connection)\s*\.\s*execute\s*\(\s*text\s*\(',
                'description': 'SQLAlchemy execute with text() - INCORRECT MIGRATION pattern',
                'category': 'SQLAlchemy Raw SQL',
                'is_incorrect_migration': True
            },
            'sqlalchemy_from_statement': {
                'regex': r'\.from_statement\s*\(\s*text\s*\(',
                'description': 'SQLAlchemy from_statement with raw SQL - INCORRECT MIGRATION',
                'category': 'SQLAlchemy Raw SQL',
                'is_incorrect_migration': True
            },
            'sqlalchemy_textual_select': {
                'regex': r'(select|insert|update|delete)\s*\(\s*text\s*\(',
                'description': 'SQLAlchemy DML with text() - INCORRECT MIGRATION',
                'category': 'SQLAlchemy Raw SQL',
                'is_incorrect_migration': True
            },
            'sqlalchemy_exec_driver_sql': {
                'regex': r'\.exec_driver_sql\s*\(',
                'description': 'SQLAlchemy exec_driver_sql() - raw SQL execution',
                'category': 'SQLAlchemy Raw SQL',
                'is_incorrect_migration': True
            },
            'sqlalchemy_raw_connection': {
                'regex': r'\.raw_connection\s*\(\s*\)',
                'description': 'SQLAlchemy raw_connection() - bypasses ORM entirely',
                'category': 'SQLAlchemy Raw SQL',
                'is_incorrect_migration': True
            },
            'sqlalchemy_textclause': {
                'regex': r'TextClause\s*\(',
                'description': 'SQLAlchemy TextClause direct usage - raw SQL',
                'category': 'SQLAlchemy Raw SQL',
                'is_incorrect_migration': True
            },
            'sqlalchemy_literal_column': {
                'regex': r'literal_column\s*\(\s*[\'\"f].*(?:SELECT|INSERT|UPDATE|DELETE)',
                'description': 'SQLAlchemy literal_column with SQL - potential injection risk',
                'category': 'SQLAlchemy Raw SQL',
                'is_incorrect_migration': True
            }
        }

        # File extensions to scan
        self.extensions = {'.py'}

        # Safe patterns - text() usage that is NOT a vulnerability
        # These are static SQL fragments used within SQLAlchemy functions
        self.safe_text_patterns = [
            # Date/time interval expressions (static, no user input)
            r'text\s*\(\s*[\'"]INTERVAL\s+\d+\s+(SECOND|MINUTE|HOUR|DAY|WEEK|MONTH|YEAR)[\'"]',
            # Used inside func.* calls (SQLAlchemy functions with text fragments)
            r'func\.\w+\s*\([^)]*text\s*\(',
            # Timezone conversions
            r'text\s*\(\s*[\'"]timezone\s*\(\s*[\'"][\w/]+[\'"]\s*,',
            # Simple cast expressions
            r'text\s*\(\s*[\'"]::\w+[\'"]',
            # ORDER BY direction only
            r'text\s*\(\s*[\'"](ASC|DESC|NULLS FIRST|NULLS LAST)[\'"]',
            # Simple SQL keywords/modifiers without variables
            r'text\s*\(\s*[\'"](DISTINCT|ALL|DEFAULT|NULL|TRUE|FALSE|NOW\(\)|CURRENT_TIMESTAMP|CURRENT_DATE)[\'"]',
        ]

        # Excluded directories
        self.excluded_dirs = {
            '__pycache__', '.git', '.pytest_cache', 'node_modules',
            'venv', 'env', '.env', 'migrations', 'static', 'media', 'tests'
        }

    def scan_codebase(self) -> List[RawQueryFinding]:
        """Scan the entire codebase for raw queries"""
        print(f"Starting scan of {len(self.base_paths)} base paths...")

        for base_path in self.base_paths:
            self._scan_directory(base_path)

        print(f"Scan complete. Found {len(self.findings)} raw query usages.")
        return self.findings

    def _scan_directory(self, directory: str):
        """Recursively scan directory for Python files"""
        for root, dirs, files in os.walk(directory):
            # Exclude specified directories
            dirs[:] = [d for d in dirs if d not in self.excluded_dirs]

            for file in files:
                if any(file.endswith(ext) for ext in self.extensions):
                    file_path = os.path.join(root, file)
                    self._scan_file(file_path)

    def _scan_file(self, file_path: str):
        """Scan individual file for raw query patterns"""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                lines = f.readlines()

            for line_num, line in enumerate(lines, 1):
                for name, pattern_info in self.patterns.items():
                    if re.search(pattern_info['regex'], line):
                        # For 'execute', perform additional checks to avoid false positives
                        if name == 'cursor_execute' and not self._is_sql_execute(line, lines, line_num):
                            continue

                        # For 'sqlalchemy_text', check if it's a safe usage pattern
                        if name == 'sqlalchemy_text' and self._is_safe_text_usage(line, lines, line_num):
                            continue

                        finding = self._create_finding(file_path, line_num, lines, name, pattern_info)
                        self.findings.append(finding)
                        break  # Move to next line after first match

        except Exception as e:
            print(f"Error scanning file {file_path}: {e}")

    def _is_sql_execute(self, line: str, lines: List[str], line_num: int) -> bool:
        """Check if .execute() call is actually executing SQL"""
        # Look for indicators that this is a SQL execute call
        line_lower = line.lower()

        # Check if line contains SQL-like patterns
        sql_indicators = [
            'select', 'insert', 'update', 'delete', 'create', 'drop', 'alter',
            'cursor', 'connection', 'sql', 'query'
        ]

        # Check current line
        if any(indicator in line_lower for indicator in sql_indicators):
            return True

        # Check surrounding context (2 lines before and after)
        context_start = max(0, line_num - 3)
        context_end = min(len(lines), line_num + 3)
        context = ''.join(lines[context_start:context_end]).lower()

        # Look for SQL-related context
        if any(indicator in context for indicator in sql_indicators):
            return True

        # Check for variable names that suggest SQL
        sql_var_patterns = [
            r'sql\s*=', r'query\s*=', r'statement\s*=',
            r'cursor\s*=', r'_cursor', r'raw_query'
        ]

        if any(re.search(pattern, context) for pattern in sql_var_patterns):
            return True

        return False

    def _is_safe_text_usage(self, line: str, lines: List[str], line_num: int) -> bool:
        """
        Check if text() usage is a safe pattern (not a SQL injection vulnerability).

        Safe patterns include:
        - Static interval expressions: text("INTERVAL 1 MONTH")
        - text() used inside func.* calls: func.date_add(..., text("..."))
        - Simple SQL keywords without variables

        Returns True if the usage is SAFE (should be skipped), False if it needs review.
        """
        # Get the full line and surrounding context
        context_start = max(0, line_num - 2)
        context_end = min(len(lines), line_num + 1)
        context = ''.join(lines[context_start:context_end])

        # Check against safe patterns
        for safe_pattern in self.safe_text_patterns:
            if re.search(safe_pattern, context, re.IGNORECASE):
                return True

        # Additional heuristics for safe usage

        # 1. Check if text() is used inside a func.* call on the same line
        # Pattern: func.something(...text(...)...)
        if re.search(r'func\.\w+\s*\([^)]*text\s*\(', line):
            # Further check: ensure the text() content is static (no variables/f-strings)
            text_match = re.search(r'text\s*\(\s*([\'"])([^"\']*)\1\s*\)', line)
            if text_match:
                text_content = text_match.group(2)
                # Safe if it's just SQL keywords, intervals, or simple expressions
                if self._is_static_sql_fragment(text_content):
                    return True

        # 2. Check if it's a .label() chain (common safe pattern)
        if re.search(r'text\s*\([^)]+\)\s*\.\s*label\s*\(', line):
            text_match = re.search(r'text\s*\(\s*([\'"])([^"\']*)\1\s*\)', line)
            if text_match and self._is_static_sql_fragment(text_match.group(2)):
                return True

        # 3. Dangerous indicators - if present, it's NOT safe
        dangerous_indicators = [
            r'f[\'"]',           # f-string interpolation
            r'\.format\s*\(',   # .format() method
            r'\%\s*\(',         # % formatting
            r'\+\s*\w+',        # string concatenation with variable
            r'\{[^}]+\}',       # curly brace interpolation
        ]

        for dangerous in dangerous_indicators:
            if re.search(dangerous, line):
                return False  # Definitely not safe

        return False  # Default: flag for review

    def _is_static_sql_fragment(self, text_content: str) -> bool:
        """
        Check if the text content is a static SQL fragment (safe).

        Static fragments are things like:
        - INTERVAL 1 MONTH
        - ASC, DESC
        - Simple type casts
        - SQL keywords without any variable parts
        """
        text_upper = text_content.upper().strip()

        # Known safe static patterns
        safe_static_patterns = [
            r'^INTERVAL\s+\d+\s+(SECOND|MINUTE|HOUR|DAY|WEEK|MONTH|YEAR)S?$',
            r'^(ASC|DESC)(\s+NULLS\s+(FIRST|LAST))?$',
            r'^::\w+$',  # Type cast
            r'^(DISTINCT|ALL)$',
            r'^(TRUE|FALSE|NULL|DEFAULT)$',
            r'^NOW\(\)$',
            r'^CURRENT_(TIMESTAMP|DATE|TIME)$',
            r'^[A-Z_]+$',  # Simple SQL keyword (no spaces, just letters/underscores)
        ]

        for pattern in safe_static_patterns:
            if re.match(pattern, text_upper):
                return True

        return False

    def _create_finding(self, file_path: str, line_num: int, lines: List[str],
                       pattern_name: str, pattern_info: Dict) -> RawQueryFinding:
        """Create a finding object with all analysis"""

        # Extract context
        context_start = max(0, line_num - 3)
        context_end = min(len(lines), line_num + 3)
        context_lines = ''.join(lines[context_start:context_end])

        # Get the specific line
        code_snippet = lines[line_num - 1].strip()

        # Analyze the code
        function_name = self._extract_function_name(lines, line_num)
        class_name = self._extract_class_name(lines, line_num)
        complexity = self._assess_complexity(code_snippet, context_lines)
        is_incorrect_migration = pattern_info.get('is_incorrect_migration', False)
        risk_level = self._assess_risk_level(code_snippet, context_lines, pattern_name, is_incorrect_migration)
        component = self._determine_component(file_path)

        # Generate suggestions
        suggested_fix = self._generate_suggestion(pattern_name, code_snippet, is_incorrect_migration)

        # Create unique ID
        unique_id = self._generate_unique_id(file_path, line_num, code_snippet)

        # Determine priority and story points
        priority = self._determine_priority(risk_level, complexity, is_incorrect_migration)
        story_points = self._estimate_story_points(complexity, risk_level)

        return RawQueryFinding(
            file_path=file_path,
            line_number=line_num,
            query_type=pattern_name,
            code_snippet=code_snippet,
            context_lines=context_lines,
            function_name=function_name,
            class_name=class_name,
            complexity=complexity,
            risk_level=risk_level,
            description=pattern_info['description'],
            suggested_fix=suggested_fix,
            category=pattern_info['category'],
            priority=priority,
            story_points=story_points,
            unique_id=unique_id,
            component=component,
            is_incorrect_migration=is_incorrect_migration
        )

    def _determine_component(self, file_path: str) -> str:
        """Determine the component from the file path."""
        # Example logic: Extract the directory name after 'olivia-backend/src'
        try:
            # Normalize path for consistent matching
            normalized_path = os.path.normpath(file_path)
            base_marker = os.path.join('olivia-backend', 'src')

            if base_marker in normalized_path:
                # Get the part of the path after the base_marker
                relative_path = normalized_path.split(base_marker)[1].strip(os.sep)
                # The component is the first directory in the relative path
                component = relative_path.split(os.sep)[0]

                # Handle cases where component might be a file in src root
                if not component or component.endswith('.py'):
                    return "Backend"

                return component
        except Exception:
            # Fallback if path logic fails
            pass

        return "Backend"

    def _extract_function_name(self, lines: List[str], line_num: int) -> str:
        """Extract function name containing the raw query"""
        for i in range(line_num - 1, max(0, line_num - 20), -1):
            line = lines[i].strip()
            match = re.match(r'def\s+([a-zA-Z0-9_]+)\s*\(', line)
            if match:
                return match.group(1)
        return "Unknown"

    def _extract_class_name(self, lines: List[str], line_num: int) -> str:
        """Extract class name containing the raw query"""
        for i in range(line_num - 1, max(0, line_num - 50), -1):
            line = lines[i].strip()
            match = re.match(r'class\s+([a-zA-Z0-9_]+)', line)
            if match:
                return match.group(1)
        return "Unknown"

    def _assess_complexity(self, code_snippet: str, context: str) -> str:
        """Assess complexity of the raw query usage"""
        complexity_indicators = 0

        # Check for SQL complexity indicators
        sql_keywords = [
            'JOIN', 'UNION', 'SUBQUERY', 'CASE', 'WHEN', 'EXISTS',
            'GROUP BY', 'ORDER BY', 'HAVING', 'WITH', 'CTE'
        ]
        for keyword in sql_keywords:
            if keyword in context.upper():
                complexity_indicators += 1

        # Check for dynamic query building
        dynamic_indicators = ['format', '%s', 'f"', "f'", '.format(', '+ sql', 'sql +']
        if any(indicator in context.lower() for indicator in dynamic_indicators):
            complexity_indicators += 1

        # Check for loops or conditions around SQL
        control_flow = ['for ', 'while ', 'if ', 'try:', 'except:', 'with ']
        if any(indicator in context.lower() for indicator in control_flow):
            complexity_indicators += 1

        # Check for multiple SQL statements
        if context.count(';') > 1:
            complexity_indicators += 1

        # Check for transaction handling
        if any(trans in context.lower() for trans in ['commit', 'rollback', 'transaction']):
            complexity_indicators += 1

        if complexity_indicators >= 5:
            return 'High'
        elif complexity_indicators >= 3:
            return 'Medium'
        else:
            return 'Low'

    def _assess_risk_level(self, code_snippet: str, context: str, pattern_name: str,
                           is_incorrect_migration: bool = False) -> str:
        """Assess risk level of the raw query usage"""
        risk_score = 0

        # Pattern-based risk
        pattern_risks = {
            'cursor_execute': 4,
            'do_raw_query': 2,
            'raw_query': 1,
            'call_procedure': 3,
            # SQLAlchemy raw query patterns - higher base risk due to incorrect migration
            'sqlalchemy_text': 5,
            'sqlalchemy_execute_text': 5,
            'sqlalchemy_from_statement': 4,
            'sqlalchemy_textual_select': 5,
            'sqlalchemy_exec_driver_sql': 5,
            'sqlalchemy_raw_connection': 6,
            'sqlalchemy_textclause': 4,
            'sqlalchemy_literal_column': 5
        }
        risk_score += pattern_risks.get(pattern_name, 1)

        # INCORRECT MIGRATION: Add extra risk score for SQLAlchemy raw queries
        # These represent failed migrations that need to be re-done properly
        if is_incorrect_migration:
            risk_score += 3  # Additional penalty for incorrect migration

        # Check for SQL injection risks
        injection_risks = ['%s', 'format', 'f"', "f'", '.format(', '+ sql', 'sql +']
        if any(indicator in context.lower() for indicator in injection_risks):
            risk_score += 3

        # Check for user input handling
        user_input_indicators = ['request.', 'input', 'params', 'args', 'kwargs']
        if any(indicator in context.lower() for indicator in user_input_indicators):
            risk_score += 2

        # Check for DDL operations (very high risk)
        ddl_operations = ['DROP', 'ALTER', 'CREATE', 'TRUNCATE']
        if any(ddl in context.upper() for ddl in ddl_operations):
            risk_score += 5

        # Check for DML operations (moderate risk)
        dml_operations = ['DELETE', 'UPDATE', 'INSERT']
        if any(dml in context.upper() for dml in dml_operations):
            risk_score += 2

        # Check for dynamic table/column names
        if any(indicator in context.lower() for indicator in ['table_name', 'column_name', 'db_name']):
            risk_score += 3

        # Check for no parameterization
        if ('execute(' in context.lower() and
            not any(param in context.lower() for param in ['query_param', 'params', '%s'])):
            risk_score += 2

        # Check for SQLAlchemy-specific risks
        if is_incorrect_migration:
            # Check for bindparams usage (slightly better but still raw SQL)
            if 'bindparam' not in context.lower() and 'params=' not in context.lower():
                risk_score += 2  # No parameterization in SQLAlchemy raw query

        if risk_score >= 8:
            return 'Critical'
        elif risk_score >= 6:
            return 'High'
        elif risk_score >= 3:
            return 'Medium'
        else:
            return 'Low'

    def _generate_suggestion(self, pattern_name: str, code_snippet: str,
                             is_incorrect_migration: bool = False) -> str:
        """Generate fix suggestions based on pattern type"""
        suggestions = {
            'cursor_execute': "Replace with SQLAlchemy ORM for safer database access with automatic parameterization and SQL injection protection",
            'do_raw_query': "Migrate to SQLAlchemy ORM with proper model definitions and query builder for type safety and security",
            'raw_query': "Replace Django raw() with SQLAlchemy ORM operations to eliminate SQL injection risks and improve maintainability",
            'call_procedure': "Consider replacing stored procedure with SQLAlchemy ORM operations or use SQLAlchemy's text() with proper parameter binding",
            # SQLAlchemy raw query patterns - INCORRECT MIGRATION suggestions
            'sqlalchemy_text': "INCORRECT MIGRATION DETECTED: Replace SQLAlchemy text() with proper ORM query using models and relationships",
            'sqlalchemy_execute_text': "INCORRECT MIGRATION DETECTED: Replace session.execute(text()) with ORM operations like session.query() or select()",
            'sqlalchemy_from_statement': "INCORRECT MIGRATION DETECTED: Replace from_statement(text()) with proper ORM query builder using filter(), join(), etc.",
            'sqlalchemy_textual_select': "INCORRECT MIGRATION DETECTED: Replace textual SQL with SQLAlchemy Core expressions (select(), insert(), update(), delete())",
            'sqlalchemy_exec_driver_sql': "INCORRECT MIGRATION DETECTED: Replace exec_driver_sql() with ORM operations - this bypasses all SQLAlchemy safety features",
            'sqlalchemy_raw_connection': "INCORRECT MIGRATION DETECTED: Replace raw_connection() with proper session management - raw connections bypass ORM entirely",
            'sqlalchemy_textclause': "INCORRECT MIGRATION DETECTED: Replace TextClause with ORM expressions using Column, Table, and relationship definitions",
            'sqlalchemy_literal_column': "INCORRECT MIGRATION DETECTED: Replace literal_column() with proper Column references from your ORM models"
        }

        base_suggestion = suggestions.get(pattern_name, "Migrate to SQLAlchemy ORM for better security and maintainability")

        # Add INCORRECT MIGRATION warning header for SQLAlchemy raw patterns
        if is_incorrect_migration:
            base_suggestion = "⚠️ INCORRECT MIGRATION: This code was migrated from Django raw SQL to SQLAlchemy raw SQL, which does NOT fix the underlying security issue. " + base_suggestion

        # Add specific suggestions based on content
        if any(join in code_snippet.upper() for join in ['JOIN', 'INNER JOIN', 'LEFT JOIN']):
            base_suggestion += ". Use SQLAlchemy's join() method or relationship() for JOIN operations with proper type checking"

        if any(indicator in code_snippet.lower() for indicator in ['%s', 'format', 'f"']):
            base_suggestion += ". SECURITY CRITICAL: Replace string formatting with SQLAlchemy's bound parameters and text() construct"

        if any(ddl in code_snippet.upper() for ddl in ['DROP', 'ALTER', 'CREATE']):
            base_suggestion += ". HIGH RISK: DDL operations should use SQLAlchemy's DDL constructs or Alembic migrations"

        if any(dml in code_snippet.upper() for dml in ['DELETE', 'UPDATE', 'INSERT']):
            base_suggestion += ". Use SQLAlchemy's session.add(), session.merge(), session.delete(), or bulk operations"

        # Add SQLAlchemy-specific security recommendations
        if is_incorrect_migration:
            base_suggestion += ". REQUIRED ACTION: Convert raw SQL to proper ORM models with relationships, use session.query() or select() with Column objects"
        else:
            base_suggestion += ". Recommended: Use SQLAlchemy Core with text() and bound parameters, or SQLAlchemy ORM with proper model relationships"

        return base_suggestion

    def _determine_priority(self, risk_level: str, complexity: str,
                           is_incorrect_migration: bool = False) -> str:
        """Determine Jira priority based on risk and complexity"""
        # Incorrect migrations should have higher priority since they represent failed fixes
        if is_incorrect_migration:
            return 'High'
        # Original behavior: simplified to always be Medium as per prompt
        return 'Medium'

    def _estimate_story_points(self, complexity: str, risk_level: str) -> int:
        """Estimate story points for the fix"""
        base_points = {
            'Low': 1,
            'Medium': 3,
            'High': 5
        }

        # Risk level mapping for points
        risk_points_map = {
            'Low': 1,
            'Medium': 3,
            'High': 5,
            'Critical': 8
        }

        complexity_points = base_points.get(complexity, 3)
        risk_points = risk_points_map.get(risk_level, 3)

        # Calculate average and adjust
        total_points = (complexity_points + risk_points) // 2

        # Ensure minimum 1 point
        return max(1, total_points)

    def _generate_unique_id(self, file_path: str, line_num: int, code_snippet: str) -> str:
        """Generate unique ID for the finding"""
        content = f"{file_path}:{line_num}:{code_snippet}"
        return hashlib.md5(content.encode()).hexdigest()[:12]

    def export_to_csv(self, output_file: str = "raw_query_findings.csv"):
        """Export findings to CSV file suitable for Jira import"""
        if not self.findings:
            print("No findings to export")
            return

        # Define CSV headers for Jira import as per prompt
        headers = [
            'Issue Type', 'Summary', 'Description', 'Priority', 'Component', 'Labels', 'Parent'
        ]

        with open(output_file, 'w', newline='', encoding='utf-8') as csvfile:
            writer = csv.writer(csvfile)
            writer.writerow(headers)

            for finding in self.findings:
                # Create Jira-friendly summary with INCORRECT MIGRATION prefix if applicable
                file_name = os.path.basename(finding.file_path)
                if finding.is_incorrect_migration:
                    summary = f"[INCORRECT MIGRATION] SQLAlchemy Raw SQL: {file_name} at line {finding.line_number}"
                else:
                    summary = f"Raw SQL Migration: {file_name} at line {finding.line_number}"

                # Create detailed description in Jira markup format
                # Different template for incorrect migrations
                if finding.is_incorrect_migration:
                    description_template = """
h2. Summary
{panel:bgColor=#ffcccc}
*⚠️ INCORRECT MIGRATION DETECTED*
This code was previously migrated from Django raw SQL to SQLAlchemy raw SQL. This is NOT a valid fix as it still contains raw SQL vulnerabilities.
{panel}

A raw SQL query of type {{%(query_type)s}} was identified. This represents an *incorrect migration* that needs to be re-done using proper SQLAlchemy ORM patterns.

h2. Context
*File Path:* {{%(file_path)s:%(line_number)d}}
*Function/Method:* {{%(function_name)s}}
*Class:* {{%(class_name)s}}
*Category:* %(category)s
*Risk Level:* %(risk_level)s
*Reference:* [View on GitHub|https://github.com/paradox-ai/olivia-backend/blob/master/%(file_path)s#L%(line_number)d]

h2. Why This Is Wrong
Migrating from Django raw SQL to SQLAlchemy text() or similar raw SQL methods does NOT fix the security issue. The code still:
- Contains raw SQL strings that may be vulnerable to SQL injection
- Bypasses ORM type safety and validation
- Misses the benefits of proper model relationships

h2. Acceptance criteria
- [ ] Replace SQLAlchemy raw SQL (text(), exec_driver_sql, etc.) with proper ORM queries
- [ ] Use SQLAlchemy models with defined relationships
- [ ] Use session.query() or select() with Column objects instead of raw strings
- [ ] Ensure parameterization through ORM, not through manual binding
- [ ] Verify that the existing functionality is maintained after the change
- [ ] Add or update unit tests to cover the new implementation

h2. Suggested Fix
%(suggested_fix)s

h2. Other information
*Code Snippet:*
{code:python}
%(code_snippet)s
{code}
"""
                else:
                    description_template = """
h2. Summary
A raw SQL query of type {{%(query_type)s}} was identified and requires migration to a safer alternative like an ORM.

h2. Context
*File Path:* {{%(file_path)s:%(line_number)d}}
*Function/Method:* {{%(function_name)s}}
*Class:* {{%(class_name)s}}
*Category:* %(category)s
*Risk Level:* %(risk_level)s
*Reference:* [View on GitHub|https://github.com/paradox-ai/olivia-backend/blob/master/%(file_path)s#L%(line_number)d]

h2. Acceptance criteria
- [ ] Replace the raw SQL query with a type-safe ORM equivalent (e.g., SQLAlchemy).
- [ ] Ensure the new implementation is protected against SQL injection.
- [ ] Verify that the existing functionality is maintained after the change.
- [ ] Add or update unit tests to cover the new implementation.

h2. Other information
*Code Snippet:*
{code:python}
%(code_snippet)s
{code}
"""
                description = description_template % {
                    "query_type": finding.query_type,
                    "file_path": finding.file_path,
                    "line_number": finding.line_number,
                    "function_name": finding.function_name,
                    "class_name": finding.class_name,
                    "category": finding.category,
                    "risk_level": finding.risk_level,
                    "suggested_fix": finding.suggested_fix,
                    "code_snippet": finding.code_snippet.strip()
                }

                # Create labels - add IncorrectMigration label if applicable
                if finding.is_incorrect_migration:
                    labels = f"RawSQL:{finding.query_type},IncorrectMigration,SecurityDebt"
                else:
                    labels = f"RawSQL:{finding.query_type}"

                writer.writerow([
                    'Bug',                      # Issue Type
                    summary,                    # Summary
                    description.strip(),        # Description
                    finding.priority,           # Priority ('High' for incorrect migrations, 'Medium' otherwise)
                    finding.component,          # Component
                    labels,                     # Labels
                    'OL-274833'                 # Parent Epic
                ])

        print(f"Exported {len(self.findings)} findings to {output_file}")
        self._print_summary()

    def _print_summary(self):
        """Print a summary of the findings"""
        if not self.findings:
            return

        print("\n--- Scan Summary ---")
        print(f"Total Findings: {len(self.findings)}")

        # Count incorrect migrations
        incorrect_migrations = sum(1 for f in self.findings if f.is_incorrect_migration)
        original_raw_sql = len(self.findings) - incorrect_migrations

        print(f"\n⚠️  INCORRECT MIGRATIONS (SQLAlchemy raw SQL): {incorrect_migrations}")
        print(f"   Original Raw SQL (needs migration): {original_raw_sql}")

        # Group by query type
        by_type = {}
        for f in self.findings:
            by_type.setdefault(f.query_type, 0)
            by_type[f.query_type] += 1
        print("\nFindings by Query Type:")
        for q_type, count in by_type.items():
            marker = " ⚠️ [INCORRECT MIGRATION]" if q_type.startswith('sqlalchemy_') else ""
            print(f"  - {q_type}: {count}{marker}")

        # Group by risk level
        by_risk = {}
        for f in self.findings:
            by_risk.setdefault(f.risk_level, 0)
            by_risk[f.risk_level] += 1
        print("\nFindings by Risk Level:")
        for risk, count in by_risk.items():
            print(f"  - {risk}: {count}")

        # Group by category
        by_category = {}
        for f in self.findings:
            by_category.setdefault(f.category, 0)
            by_category[f.category] += 1
        print("\nFindings by Category:")
        for category, count in by_category.items():
            marker = " ⚠️ [NEEDS RE-MIGRATION]" if category == 'SQLAlchemy Raw SQL' else ""
            print(f"  - {category}: {count}{marker}")

        print("--------------------\n")

    def export_to_json(self, output_file: str = "raw_query_findings.json"):
        """Export findings to JSON file for detailed analysis"""
        if not self.findings:
            print("No findings to export to JSON")
            return

        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump([asdict(finding) for finding in self.findings], f, indent=2)
        print(f"Exported detailed findings to {output_file}")


def main():
    """Main function to run the scanner"""

    # Define paths to scan based on your workspace
    base_paths = [
        "/Users/phuong.nguyen2/Documents/projects/olivia-backend/src",
    ]

    # Create scanner instance
    scanner = RawQueryScanner(base_paths)

    # Scan codebase
    scanner.scan_codebase()

    # Export results
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    csv_file = f"jira_import_{timestamp}.csv"
    json_file = f"raw_query_findings_{timestamp}.json"

    scanner.export_to_csv(csv_file)
    scanner.export_to_json(json_file)

    print("\nFiles created:")
    print(f"  - {csv_file} (for Jira import)")
    print(f"  - {json_file} (for additional analysis)")


if __name__ == "__main__":
    main()
