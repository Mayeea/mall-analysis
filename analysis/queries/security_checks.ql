/**
 * @name Security Checks Analysis
 * @description Identify security checks, authentication, and authorization in API endpoints
 * @kind problem
 * @problem.severity info
 * @id java/security-checks-analysis
 * @tags security
 *       spring-boot
 *       authentication
 *       authorization
 */

import java
import semmle.code.java.frameworks.spring.SpringController
import semmle.code.java.frameworks.spring.SpringRequestMapping
import semmle.code.java.frameworks.spring.SpringSecurity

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
 * Security annotations
 */
class SecurityAnnotation extends Annotation {
  SecurityAnnotation() {
    this.getType().hasQualifiedName("org.springframework.security.access.prepost", ["PreAuthorize", "PostAuthorize"]) or
    this.getType().hasQualifiedName("org.springframework.security.access.annotation", "Secured") or
    this.getType().hasQualifiedName("javax.annotation.security", ["RolesAllowed", "PermitAll", "DenyAll"]) or
    this.getType().hasQualifiedName("org.springframework.web.bind.annotation", "CrossOrigin")
  }
}

/**
 * Validation annotations
 */
class ValidationAnnotation extends Annotation {
  ValidationAnnotation() {
    this.getType().hasQualifiedName("javax.validation.constraints", _) or
    this.getType().hasQualifiedName("org.hibernate.validator.constraints", _) or
    this.getType().hasQualifiedName("org.springframework.validation.annotation", "Validated")
  }
}

/**
 * Authentication check methods
 */
class AuthenticationCheck extends MethodAccess {
  AuthenticationCheck() {
    this.getMethod().hasName(["isAuthenticated", "getPrincipal", "getAuthentication"]) or
    this.getMethod().getDeclaringType().hasQualifiedName("org.springframework.security.core.context", "SecurityContextHolder")
  }
}

/**
 * Authorization check methods
 */
class AuthorizationCheck extends MethodAccess {
  AuthorizationCheck() {
    this.getMethod().hasName(["hasRole", "hasAuthority", "hasPermission"]) or
    this.getMethod().getDeclaringType().hasQualifiedName("org.springframework.security.access.expression", _)
  }
}

// Find API endpoints with security annotations
from ApiEndpoint endpoint, SecurityAnnotation secAnnot
where secAnnot.getAnnotatedElement() = endpoint or secAnnot.getAnnotatedElement() = endpoint.getDeclaringType()
select endpoint,
  "API endpoint " + endpoint.getName() + " has security annotation: " + secAnnot.getType().getName(),
  endpoint.getLocation().getFile().getRelativePath(),
  endpoint.getLocation().getStartLine(),
  "security_annotation",
  secAnnot.getType().getName()

// Find API endpoints with validation annotations
from ApiEndpoint endpoint, ValidationAnnotation validAnnot, Parameter param
where param = endpoint.getAParameter() and validAnnot.getAnnotatedElement() = param
select endpoint,
  "API endpoint " + endpoint.getName() + " has validation on parameter " + param.getName() + ": " + validAnnot.getType().getName(),
  endpoint.getLocation().getFile().getRelativePath(),
  endpoint.getLocation().getStartLine(),
  "validation_annotation",
  validAnnot.getType().getName()

// Find authentication checks in API endpoints
from ApiEndpoint endpoint, AuthenticationCheck authCheck
where authCheck.getEnclosingCallable() = endpoint
select endpoint,
  "API endpoint " + endpoint.getName() + " performs authentication check: " + authCheck.getMethod().getName(),
  authCheck.getLocation().getFile().getRelativePath(),
  authCheck.getLocation().getStartLine(),
  "authentication_check",
  authCheck.getMethod().getName()

// Find authorization checks in API endpoints
from ApiEndpoint endpoint, AuthorizationCheck authzCheck
where authzCheck.getEnclosingCallable() = endpoint
select endpoint,
  "API endpoint " + endpoint.getName() + " performs authorization check: " + authzCheck.getMethod().getName(),
  authzCheck.getLocation().getFile().getRelativePath(),
  authzCheck.getLocation().getStartLine(),
  "authorization_check",
  authzCheck.getMethod().getName()