```
def match = declaration.contains('(')
    ? (declaration =~ /^\w+\s*\(\s*(['"])([\w.-]+):([\w.-]+)(?::([\w.-]+|\$\{\w+\}))?\1\s*\)$/)
    : (declaration =~ /^\w+\s+(['"])([\w.-]+):([\w.-]+)(?::([\w.-]+|\$\{\w+\}))?\1$/)
```
