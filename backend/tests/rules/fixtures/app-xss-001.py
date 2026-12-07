from markupsafe import Markup


def positives(comment, name):
    # ruleid: APP-XSS-001.python
    return Markup(comment) + Markup("<i>%s</i>" % name)


def positive_two(bio):
    # ruleid: APP-XSS-001.python
    return Markup(bio)


def negatives(name):
    # ok: APP-XSS-001.python
    banner = Markup("<b>Welcome</b>")
    # ok: APP-XSS-001.python
    return banner + Markup.escape(name)
