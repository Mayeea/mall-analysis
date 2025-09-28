/**
 * @name SQL Injection Detection
 * @description Detect potential SQL injection vulnerabilities in API endpoints
 * @kind path-problem
 * @problem.severity error
 * @id java/sql-injection-detection
 * @tags security
 *       sql-injection
 *       spring-boot
 */

import java
import semmle.code.java.dataflow.TaintTracking
import semmle.code.java.frameworks.spring.SpringController
import semmle.code.java.frameworks.spring.SpringRequestMapping

/**
 * A Spring Boot API endpoint parameter
 */
class ApiParameter extends Parameter {
  ApiParameter() {
    exists(Method m |
      m.getAParameter() = this and
      m.getDeclaringType() instanceof SpringControllerClass and
      m.hasAnnotation("org.springframework.web.bind.annotation", 
        ["RequestMapping", "GetMapping", "PostMapping", "PutMapping", "DeleteMapping", "PatchMapping"])
    )
  }
}

/**
 * A SQL query construction sink
 */
class SqlSink extends Expr {
  SqlSink() {
    // String concatenation that might be used in SQL
    exists(AddExpr add |
      add = this and
      add.getAnOperand().getType() instanceof TypeString and
      add.toString().regexpMatch(".*(?i)(select|insert|update|delete|from|where|order|group).*")
    ) or
    // JDBC Statement methods
    exists(MethodAccess ma |
      ma = this and
      ma.getMethod().getDeclaringType().hasQualifiedName("java.sql", ["Statement", "PreparedStatement"]) and
      ma.getMethod().hasName(["executeQuery", "executeUpdate", "execute"])
    ) or
    // MyBatis dynamic SQL
    exists(MethodAccess ma |
      ma = this and
      ma.getMethod().getDeclaringType().hasAnnotation("org.apache.ibatis.annotations", "Mapper") and
      ma.getAnArgument() = this
    ) or
    // Spring JDBC Template
    exists(MethodAccess ma |
      ma = this and
      ma.getMethod().getDeclaringType().hasQualifiedName("org.springframework.jdbc.core", "JdbcTemplate") and
      ma.getMethod().hasName(["query", "queryForObject", "queryForList", "update"])
    )
  }
}

/**
 * Taint tracking configuration for SQL injection
 */
module SqlInjectionConfig implements TaintTracking::ConfigSig {
  predicate isSource(DataFlow::Node source) {
    source.asParameter() instanceof ApiParameter
  }
  
  predicate isSink(DataFlow::Node sink) {
    sink.asExpr() instanceof SqlSink
  }
  
  predicate isAdditionalTaintStep(DataFlow::Node node1, DataFlow::Node node2) {
    // String concatenation
    exists(AddExpr add |
      add.getAnOperand() = node1.asExpr() and
      add = node2.asExpr()
    ) or
    // String formatting
    exists(MethodAccess ma |
      ma.getMethod().hasName(["format", "formatted"]) and
      ma.getQualifier() = node1.asExpr() and
      ma = node2.asExpr()
    )
  }
  
  predicate isSanitizer(DataFlow::Node node) {
    // Parameterized queries are safe
    exists(MethodAccess ma |
      ma.getMethod().getDeclaringType().hasQualifiedName("java.sql", "PreparedStatement") and
      ma.getMethod().hasName(["setString", "setInt", "setLong", "setDouble", "setBoolean"]) and
      ma.getAnArgument() = node.asExpr()
    ) or
    // Spring's NamedParameterJdbcTemplate is safe
    exists(MethodAccess ma |
      ma.getMethod().getDeclaringType().hasQualifiedName("org.springframework.jdbc.core.namedparam", "NamedParameterJdbcTemplate") and
      ma.getAnArgument() = node.asExpr()
    )
  }
}

module SqlInjectionFlow = TaintTracking::Global<SqlInjectionConfig>;

from SqlInjectionFlow::PathNode source, SqlInjectionFlow::PathNode sink, ApiParameter param
where
  SqlInjectionFlow::flowPath(source, sink) and
  source.getNode().asParameter() = param
select sink.getNode(),
  "Potential SQL injection vulnerability: user input from parameter '" + param.getName() + 
  "' flows to SQL query without proper sanitization",
  source, sink,
  param.getCallable().getLocation().getFile().getRelativePath(),
  param.getCallable().getLocation().getStartLine(),
  sink.getNode().getLocation().getFile().getRelativePath(),
  sink.getNode().getLocation().getStartLine()