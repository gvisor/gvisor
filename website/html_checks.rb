#
# HTMLProofer checks for the gVisor website.
#

# These are the parts of HTMLProofer that check_html uses. Loading all of it
# also loads html-proofer/url_validator, which checks external links and needs
# libcurl, a library that Bazel does not provide.
%w[
  utils cache check configuration element issue log runner
  check/favicon check/html check/images check/links check/scripts
].each { |name| require "html-proofer/#{name}" }

# NoOpenerCheck checks to make sure links with target=_blank include the
# rel=noopener attribute.
class NoOpenerCheck < ::HTMLProofer::Check
  def run
    @html.css('a').each do |node|
      link = create_element(node)
      line = node.line

      rel = link.respond_to?(:rel) ? link.rel.split(' ') : []

      if link.respond_to?(:target) && link.target == "_blank" && !rel.include?("noopener")
        return add_issue("You should set rel=noopener for links with target=_blank", line: line)
      end
    end
  end
end

def check_html(directory)
  options = {
    :type => :directory,
    :check_html => true,
    :check_favicon => true,
    :disable_external => true,
  }

  HTMLProofer::Runner.new([directory], options).run
end
