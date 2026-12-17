# Copyright 2026 The gVisor Authors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

require "fileutils"
require "jekyll"
require "rouge"
require "rubygems/package"
require "time"
require "tmpdir"
require "zlib"
require_relative "html_checks"

# Bazel's local sandbox presents declared files as symlinks. Materialize
# them when staging the site so the archive contains files, not build paths.
def copy_inputs(source, destination)
  Dir.glob("**/*", File::FNM_DOTMATCH, base: source).each do |path|
    next if path == "."

    input = File.join(source, path)
    output = File.join(destination, path)
    if File.file?(input)
      FileUtils.copy_file(input, output)
    elsif File.directory?(input) && !File.symlink?(input)
      FileUtils.mkdir_p(output)
    else
      raise "Unexpected website input: #{input}"
    end
  end
end

output, node, zone, time_file, server, static_files, *source_dirs =
  ARGV.map { |path| File.expand_path(path) }
ENV["PATH"] = File.dirname(File.realpath(node))
publication_time_text = File.read(time_file).strip
if publication_time_text.empty?
  abort("Set --repo_env=WEBSITE_PUBLICATION_TIME=<RFC3339 timestamp>, or use make website-build.")
end
unless publication_time_text.match?(/(?:Z|[+-][0-9]{2}:[0-9]{2})\z/)
  abort("WEBSITE_PUBLICATION_TIME must include Z or an explicit UTC offset.")
end
Dir.mktmpdir do |tmp|
  ENV["TZ"] = ":#{zone}"
  publication_time = Time.iso8601(publication_time_text).getlocal

  source = File.join(tmp, "input")
  root = File.join(tmp, "output")
  destination = File.join(root, "_site")
  FileUtils.mkdir_p(source)
  FileUtils.mkdir_p(destination)
  source_dirs.each { |dir| copy_inputs(dir, source) }

  css = File.join(source, "_sass", "syntax.css")
  File.open(css, "w") do |file|
    Rouge::Theme.find("github").new.render { |line| file.puts(line) }
  end

  # Jekyll writes Sass source paths relative to the working directory.
  # Run it two levels below tmp, as the Jekyll image ran it in /srv/jekyll
  # with its input in /input, so the paths start with ../../input and do
  # not contain the name of the temporary directory.
  work = File.join(tmp, "srv", "jekyll")
  FileUtils.mkdir_p(work)
  config = Jekyll.configuration("source" => source, "destination" => destination, "future" => true, "time" => publication_time)
  # Jekyll sorts pages only by file name, so pages with the same name keep the
  # order in which the file system lists their directories.
  Jekyll::Hooks.register(:site, :post_read) do |site|
    site.pages.sort_by! { |page| [page.name, page.path] }
  end
  Dir.chdir(work) { Jekyll::Site.new(config).process }

  copy_inputs(static_files, destination)
  check_html(destination)
  FileUtils.copy_file(server, File.join(root, "server"))

  # The file server uses archive modification times for conditional requests.
  ENV["SOURCE_DATE_EPOCH"] = publication_time.to_i.to_s
  Dir.chdir(root) do
    Zlib::GzipWriter.open(output) do |gzip|
      gzip.mtime = 0
      Gem::Package::TarWriter.new(gzip) do |archive|
        Dir.glob("./**/*", File::FNM_DOTMATCH).each do |path|
          next if path == "./."

          # Use fixed modes: those in tmp depend on the umask and on the inputs.
          stat = File.lstat(path)
          if stat.directory?
            archive.mkdir(path, 0o755)
          elsif stat.file?
            mode = path == "./server" ? 0o755 : 0o644
            archive.add_file_simple(path, mode, stat.size) { |entry| IO.copy_stream(path, entry) }
          else
            raise "Unexpected archive input: #{path}"
          end
        end
      end
    end
  end
end
