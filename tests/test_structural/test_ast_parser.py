"""Tests for AST parser."""

from secloop.structural.ast_parser import TreeSitterParser


class TestTreeSitterParser:
    def test_fallback_parse_python(self):
        source = """def hello():
    x = 1
    return x
"""
        ast = TreeSitterParser.parse(source, "python")
        assert ast.node_type == "module"
        assert len(ast.children) > 0

    def test_fallback_parse_javascript(self):
        source = """function greet(name) {
    const msg = "Hello " + name;
    return msg;
}
"""
        ast = TreeSitterParser.parse(source, "javascript")
        assert ast.node_type == "module"
        assert len(ast.children) > 0

    def test_classify_function_def(self):
        source = "def my_function():\n    pass"
        ast = TreeSitterParser.parse(source, "python")
        func_nodes = [c for c in ast.children if "function" in c.node_type]
        assert len(func_nodes) >= 1

    def test_classify_import(self):
        source = "import os\nfrom sys import argv"
        ast = TreeSitterParser.parse(source, "python")
        import_nodes = [c for c in ast.children if "import" in c.node_type]
        assert len(import_nodes) >= 1

    def test_empty_source(self):
        ast = TreeSitterParser.parse("", "python")
        assert ast.node_type == "module"
        assert len(ast.children) == 0

    def test_comments_skipped(self):
        source = "# this is a comment\nx = 1"
        ast = TreeSitterParser.parse(source, "python")
        comment_nodes = [c for c in ast.children if "comment" in c.text.lower()]
        assert len(comment_nodes) == 0
