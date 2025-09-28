/**
 * @name Business Logic Analysis
 * @description Identify critical business logic operations in API endpoints
 * @kind problem
 * @problem.severity info
 * @id java/business-logic-analysis
 * @tags security
 *       business-logic
 *       spring-boot
 */

import java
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
}

/**
 * Critical business operations
 */
class CriticalBusinessOperation extends MethodAccess {
  CriticalBusinessOperation() {
    // Payment operations
    this.getMethod().getName().regexpMatch("(?i).*(pay|payment|charge|refund|transfer|withdraw|deposit).*") or
    // Order operations
    this.getMethod().getName().regexpMatch("(?i).*(order|purchase|buy|sell|checkout).*") or
    // User management operations
    this.getMethod().getName().regexpMatch("(?i).*(register|login|logout|password|reset|activate|deactivate).*") or
    // Permission operations
    this.getMethod().getName().regexpMatch("(?i).*(grant|revoke|permission|role|privilege|access).*") or
    // Financial operations
    this.getMethod().getName().regexpMatch("(?i).*(balance|account|credit|debit|transaction).*") or
    // Data modification operations
    this.getMethod().getName().regexpMatch("(?i).*(create|update|delete|modify|change|remove).*") and
    not this.getMethod().getName().regexpMatch("(?i).*(get|find|list|search|query|read|view).*")
  }
  
  string getOperationType() {
    if this.getMethod().getName().regexpMatch("(?i).*(pay|payment|charge|refund|transfer|withdraw|deposit).*")
    then result = "PAYMENT"
    else if this.getMethod().getName().regexpMatch("(?i).*(order|purchase|buy|sell|checkout).*")
    then result = "ORDER"
    else if this.getMethod().getName().regexpMatch("(?i).*(register|login|logout|password|reset|activate|deactivate).*")
    then result = "USER_MANAGEMENT"
    else if this.getMethod().getName().regexpMatch("(?i).*(grant|revoke|permission|role|privilege|access).*")
    then result = "PERMISSION"
    else if this.getMethod().getName().regexpMatch("(?i).*(balance|account|credit|debit|transaction).*")
    then result = "FINANCIAL"
    else if this.getMethod().getName().regexpMatch("(?i).*(create|update|delete|modify|change|remove).*")
    then result = "DATA_MODIFICATION"
    else result = "OTHER"
  }
  
  string getRiskLevel() {
    if this.getOperationType() = "PAYMENT" or this.getOperationType() = "FINANCIAL"
    then result = "HIGH"
    else if this.getOperationType() = "ORDER" or this.getOperationType() = "PERMISSION"
    then result = "MEDIUM"
    else result = "LOW"
  }
}

/**
 * Conditional logic that might indicate business rules
 */
class BusinessLogicCondition extends IfStmt {
  BusinessLogicCondition() {
    exists(ApiEndpoint endpoint |
      this.getEnclosingCallable() = endpoint and
      (
        // Amount/quantity checks
        this.getCondition().toString().regexpMatch(".*(?i)(amount|quantity|price|balance|limit).*") or
        // Status checks
        this.getCondition().toString().regexpMatch(".*(?i)(status|state|enabled|active|valid).*") or
        // Permission checks
        this.getCondition().toString().regexpMatch(".*(?i)(role|permission|access|auth).*") or
        // Time-based checks
        this.getCondition().toString().regexpMatch(".*(?i)(time|date|expire|valid|before|after).*")
      )
    )
  }
  
  string getConditionType() {
    if this.getCondition().toString().regexpMatch(".*(?i)(amount|quantity|price|balance|limit).*")
    then result = "AMOUNT_CHECK"
    else if this.getCondition().toString().regexpMatch(".*(?i)(status|state|enabled|active|valid).*")
    then result = "STATUS_CHECK"
    else if this.getCondition().toString().regexpMatch(".*(?i)(role|permission|access|auth).*")
    then result = "PERMISSION_CHECK"
    else if this.getCondition().toString().regexpMatch(".*(?i)(time|date|expire|valid|before|after).*")
    then result = "TIME_CHECK"
    else result = "OTHER"
  }
}

/**
 * Exception handling that might indicate business logic
 */
class BusinessException extends ThrowStmt {
  BusinessException() {
    exists(ApiEndpoint endpoint |
      this.getEnclosingCallable() = endpoint and
      this.getExpr().(ClassInstanceExpr).getConstructedType().getName().regexpMatch(".*(?i)(business|validation|illegal|invalid|unauthorized|forbidden).*")
    )
  }
}

// Find critical business operations in API endpoints
from ApiEndpoint endpoint, CriticalBusinessOperation criticalOp
where criticalOp.getEnclosingCallable() = endpoint
select endpoint,
  "Critical business operation '" + criticalOp.getMethod().getName() + "' (" + criticalOp.getOperationType() + 
  ") with risk level " + criticalOp.getRiskLevel() + " in API endpoint " + endpoint.getName(),
  criticalOp.getLocation().getFile().getRelativePath(),
  criticalOp.getLocation().getStartLine(),
  "critical_operation",
  criticalOp.getOperationType(),
  criticalOp.getRiskLevel()

// Find business logic conditions
from ApiEndpoint endpoint, BusinessLogicCondition condition
where condition.getEnclosingCallable() = endpoint
select endpoint,
  "Business logic condition (" + condition.getConditionType() + ") in API endpoint " + endpoint.getName() + 
  ": " + condition.getCondition().toString(),
  condition.getLocation().getFile().getRelativePath(),
  condition.getLocation().getStartLine(),
  "business_condition",
  condition.getConditionType()

// Find business exceptions
from ApiEndpoint endpoint, BusinessException exception
where exception.getEnclosingCallable() = endpoint
select endpoint,
  "Business exception thrown in API endpoint " + endpoint.getName() + 
  ": " + exception.getExpr().(ClassInstanceExpr).getConstructedType().getName(),
  exception.getLocation().getFile().getRelativePath(),
  exception.getLocation().getStartLine(),
  "business_exception",
  exception.getExpr().(ClassInstanceExpr).getConstructedType().getName()