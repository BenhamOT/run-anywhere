Feature: A sandbox and its process, end to end
  The operator creates a sandbox with one managed process, reaches the
  process through the forwarded port, updates the process, restarts it,
  and destroys the sandbox. Every step drives a real surface: the UI
  server's HTTP API, or the CLI for the one verb the UI does not expose.

  Scenario: Create a sandbox with a web process and reach it
    Given a draft policy named "it-web" with runtime "python3" and forwarded port 8000
    And the draft has a process "web" that runs "python3 -m http.server 8000" with ready port 8000
    When I preview the draft and create the sandbox with the digest the preview showed
    Then the create job succeeds
    And the session "it-web" records the process "web"
    And guest port 8000 of "it-web" answers HTTP from this machine

  Scenario: Update the process and reach it after the restart
    When I edit the process "web" on "it-web" to run "python3 -m http.server 8000 --bind 0.0.0.0"
    And I restart the process "web" on "it-web" through the UI
    Then the process restart job succeeds
    And the session "it-web" records the command "python3 -m http.server 8000 --bind 0.0.0.0" for process "web"
    And guest port 8000 of "it-web" answers HTTP from this machine

  Scenario: Destroy the sandbox
    When I destroy the session "it-web" through the UI
    Then the destroy job succeeds
    And the session "it-web" is gone
