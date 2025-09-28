/**
 * @name Spring Boot API Endpoints
 * @description Find all Spring Boot API endpoints with their HTTP methods and paths
 * @kind problem
 * @problem.severity info
 * @id java/spring-boot-api-endpoints
 * @tags security
 *       spring-boot
 *       api
 */

import java
import semmle.code.java.frameworks.spring.SpringController
import semmle.code.java.frameworks.spring.SpringRequestMapping

from Method method, SpringRequestMappingAnnotation mapping, SpringControllerClass controller
where
  method.getDeclaringType() = controller and
  method.hasAnnotation("org.springframework.web.bind.annotation", 
    ["RequestMapping", "GetMapping", "PostMapping", "PutMapping", "DeleteMapping", "PatchMapping"]) and
  mapping.getAnnotatedElement() = method
select method,
  "API Endpoint: " + mapping.getHttpMethod() + " " + mapping.getPath() +
  " in controller " + controller.getName() +
  " at " + method.getLocation().toString(),
  method.getLocation().getFile().getRelativePath(),
  method.getLocation().getStartLine(),
  controller.getName(),
  method.getName(),
  mapping.getHttpMethod(),
  mapping.getPath()