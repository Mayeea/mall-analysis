/**
 * @name API Execution Paths
 * @description Trace execution paths from API endpoints to database operations
 * @kind path-problem
 * @problem.severity info
 * @id java/api-execution-paths
 * @tags security
 *       spring-boot
 *       data-flow
 */

import java
import semmle.code.java.dataflow.DataFlow
import semmle.code.java.frameworks.spring.SpringController
import semmle.code.java.frameworks.spring.SpringRequestMapping

/**
 * A Spring Boot API endpoint method
 */
class ApiEndpoint extends Method {
  ApiEndpoint() {
    this.getDeclaringType() instanceof SpringControllerClass and
    this.hasAnnotation("org.springframework.web.bind.annotation", 
      ["RequestMapping", "GetMapping", "PostMapping", "PutMapping", "DeleteMapping", "PatchMapping"])
  }
  
  string getHttpMethod() {
    exists(SpringRequestMappingAnnotation mapping |
      mapping.getAnnotatedElement() = this |
      result = mapping.getHttpMethod()
    )
  }
  
  string getPath() {
    exists(SpringRequestMappingAnnotation mapping |
      mapping.getAnnotatedElement() = this |
      result = mapping.getPath()
    )
  }
}

/**
 * A database operation method call
 */
class DatabaseOperation extends MethodAccess {
  DatabaseOperation() {
    // JPA Repository methods
    this.getMethod().getDeclaringType().getASupertype*().hasQualifiedName("org.springframework.data.repository", "Repository") or
    // MyBatis Mapper methods
    this.getMethod().getDeclaringType().hasAnnotation("org.apache.ibatis.annotations", "Mapper") or
    // JDBC operations
    this.getMethod().getDeclaringType().hasQualifiedName("java.sql", ["Statement", "PreparedStatement", "CallableStatement"]) or
    // Spring JDBC Template
    this.getMethod().getDeclaringType().hasQualifiedName("org.springframework.jdbc.core", "JdbcTemplate")
  }
  
  string getOperationType() {
    if this.getMethod().getName().matches("find%") or this.getMethod().getName().matches("get%") or this.getMethod().getName().matches("select%")
    then result = "SELECT"
    else if this.getMethod().getName().matches("save%") or this.getMethod().getName().matches("insert%")
    then result = "INSERT"
    else if this.getMethod().getName().matches("update%")
    then result = "UPDATE"
    else if this.getMethod().getName().matches("delete%") or this.getMethod().getName().matches("remove%")
    then result = "DELETE"
    else result = "UNKNOWN"
  }
}

/**
 * Data flow from API endpoints to database operations
 */
module ApiToDbConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) {
    exists(ApiEndpoint endpoint |
      source.asParameter() = endpoint.getAParameter()
    )
  }
  
  predicate isSink(DataFlow::Node sink) {
    exists(DatabaseOperation dbOp |
      sink.asExpr() = dbOp.getAnArgument()
    )
  }
}

module ApiToDbFlow = DataFlow::Global<ApiToDbConfig>;

from ApiToDbFlow::PathNode source, ApiToDbFlow::PathNode sink, ApiEndpoint endpoint, DatabaseOperation dbOp
where
  ApiToDbFlow::flowPath(source, sink) and
  source.getNode().asParameter() = endpoint.getAParameter() and
  sink.getNode().asExpr() = dbOp.getAnArgument()
select endpoint,
  "Data flow from API endpoint " + endpoint.getName() + " (" + endpoint.getHttpMethod() + " " + endpoint.getPath() + ")" +
  " to database operation " + dbOp.getMethod().getName() + " (" + dbOp.getOperationType() + ")",
  source, sink,
  endpoint.getLocation().getFile().getRelativePath(),
  endpoint.getLocation().getStartLine(),
  dbOp.getLocation().getFile().getRelativePath(),
  dbOp.getLocation().getStartLine(),
  dbOp.getOperationType()