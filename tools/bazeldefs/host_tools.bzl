"""The execution platforms whose image has programs and libraries."""

# The exec_compatible_with of a target whose actions need programs or libraries
# of the image that they run in, such as Bash. The image of the default
# execution platforms has none.
#
# READ GUIDANCE IN //tools/host_tools/host_tools.py BEFORE YOU USE THIS. It says
# what to do instead. A check fails for each target that is not listed there.
NEEDS_HOST_TOOLS = [str(Label(":has_host_tools"))]
