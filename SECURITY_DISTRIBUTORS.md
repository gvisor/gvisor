# Security Distributor List

The private security distributor list gives distributors and operators of gVisor
early notification of issues under embargo, as the
[embargo policy](SECURITY.md#embargo-policy) specifies, so that they can prepare
fixes for their users. The Security Response Team owns and moderates the list.
The list is for notifications only. Do not use it to report vulnerabilities.

The address of the list is to be determined (TBD).

A notification contains the description of the issue, its classification, the
affected versions, the disclosure date and time, and the fix. If there is no
fix, the notification contains the available mitigations. The fix is a patch
file against the `master` branch, made from the private fork of the advisory and
attached to the notification. During the embargo, the Security Response Team
does not supply binaries. Each member applies the patch to the versions that it
uses, and builds its own binaries. After the disclosure time, the project
publishes releases that contain the fix, as the
[backport policy](g3doc/release.md#backport-policy) specifies.

## Membership criteria

An organization can become a member if it is one of these:

-   A **distributor**: it publishes a maintained distribution or product that
    contains gVisor, for users outside the organization.
-   A **platform operator**: it uses gVisor as a security boundary for workloads
    that persons outside the organization control, in a service that is
    available to the public.

An organization must also meet all of these conditions:

-   Give a monitored role address as the contact. A personal address is not
    permitted.
-   Show public evidence of the distribution or service, and of its use of
    gVisor.
-   Publish a contact for security reports about the distribution or service.
-   Not be only a rebuild of the distribution of a different member, or a
    customer of the service of a different member. Such organizations get their
    fixes from that member.
-   Accept the [member obligations](#member-obligations).
-   Have a gVisor maintainer or a current member who vouches for the
    organization.
-   Agree to test the fix from a notification when the Security Response Team
    asks, and to report the results.

Organizations that use gVisor only for their own workloads are not eligible.

## How to apply

Open a [GitHub issue](https://github.com/gvisor/gvisor/issues/new) with the
title "Distributor list application: *organization*". Include the name of the
organization, the category, the evidence for each criterion, and the name of the
person who vouches for the organization. Do not put the contact address in the
issue. The Security Response Team asks for it after approval.

The Security Response Team decides on applications by lazy consensus. An
applicant can appeal a refusal to the maintainers.

The Security Response Team examines the membership each year, and removes
members that no longer meet the criteria.

## Members

Organization | Category
------------ | --------
*None*       |

## Member obligations

-   Keep embargoed information inside the teams that must have it to prepare and
    release the fix. Each person who gets the information must obey these
    obligations.
-   Use the information only to protect your own users.
-   Before the disclosure time, you can tell your users only that there is an
    issue, and the disclosure date.
-   Do not share fixes or binaries outside your organization. Members can share
    them with other members if the Security Response Team approves.
-   Do not publish patched source code, packages or images before the disclosure
    time.
-   If embargoed information goes to a person who must not have it, immediately
    tell the Security Response Team what information it was and who got it.

A platform operator can install the fix before the disclosure time on systems
that it operates, if users of the service cannot get the binary. A notification
can limit this permission if the change in behavior could show what the issue
is.

The Security Response Team can remove a member that does not obey these
obligations.
