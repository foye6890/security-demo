```
def coordinatePattern =
    /(['"])([\w.-]+):([\w.-]+)(?::([\w.-]+|\$\{\w+\})(?::([\w.-]+))?)?\1/

def match

if (declaration ==~ /^\w+\s*\(\s*platform\s*\(.*/) {
    match = declaration =~
        /^\w+\s*\(\s*platform\s*\(\s*${coordinatePattern}\s*\)\s*\)$/
} else if (declaration.contains('(')) {
    match = declaration =~
        /^\w+\s*\(\s*${coordinatePattern}\s*\)(?:\s*\{)?$/
} else {
    match = declaration =~
        /^\w+\s+${coordinatePattern}(?:\s*\{)?$/
}
```
