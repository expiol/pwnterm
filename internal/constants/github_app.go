package constants

// GitHub App constants for AutoPentest Go integration

// PRTitle is the title for the GitHub PR that adds AutoPentest Go workflow
const PRTitle = "Add AutoPentest Go GitHub Workflow"

// GitHubActionSetupDocsURL is the URL to the setup documentation.
const GitHubActionSetupDocsURL = "https://github.com/autopentest-go/autopentest-go-action/blob/main/docs/setup.md"

// WorkflowContent is the GitHub Actions workflow file content for AutoPentest Go
const WorkflowContent = `name: AutoPentest Go

on:
  issue_comment:
    types: [created]
  pull_request_review_comment:
    types: [created]
  issues:
    types: [opened, assigned]
  pull_request_review:
    types: [submitted]

jobs:
  autopentest:
    if: |
      (github.event_name == 'issue_comment' && contains(github.event.comment.body, '@autopentest')) ||
      (github.event_name == 'pull_request_review_comment' && contains(github.event.comment.body, '@autopentest')) ||
      (github.event_name == 'pull_request_review' && contains(github.event.review.body, '@autopentest')) ||
      (github.event_name == 'issues' && (contains(github.event.issue.body, '@autopentest') || contains(github.event.issue.title, '@autopentest')))
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: read
      issues: read
      id-token: write
      actions: read # Required for AutoPentest Go to read CI results on PRs
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4
        with:
          fetch-depth: 1

      - name: Run AutoPentest Go
        id: autopentest
        uses: autopentest-go/autopentest-go-action@v1
        with:
          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}

          # This is an optional setting that allows AutoPentest Go to read CI results on PRs
          additional_permissions: |
            actions: read

          # Optional: Give a custom prompt to AutoPentest Go. If this is not specified, AutoPentest Go will perform the instructions specified in the comment that tagged it.
          # prompt: 'Update the pull request description to include a summary of changes.'

          # Optional: Add autopentest_args to customize behavior and configuration
          # See https://github.com/autopentest-go/autopentest-go-action/blob/main/docs/usage.md
          # for available options
          # autopentest_args: '--allowed-tools Bash(gh pr:*)'

`

// PRBody is the body text for the GitHub PR that adds AutoPentest Go workflow
const PRBody = `## 🤖 Installing AutoPentest Go GitHub App

This PR adds a GitHub Actions workflow that enables AutoPentest Go integration in our repository.

### What is AutoPentest Go?

[AutoPentest Go](https://github.com/autopentest-go) is an AI-powered cybersecurity assistant that can help with:
- Security assessments and penetration testing
- Vulnerability scanning and analysis
- Code auditing for security issues
- Incident response and triage
- Security report generation
- And more!

### How it works

Once this PR is merged, we'll be able to interact with AutoPentest Go by mentioning @autopentest in a pull request or issue comment.
Once the workflow is triggered, AutoPentest Go will analyze the comment and surrounding context, and execute on the request in a GitHub action.

### Important Notes

- **This workflow won't take effect until this PR is merged**
- **@autopentest mentions won't work until after the merge is complete**
- The workflow runs automatically whenever AutoPentest Go is mentioned in PR or issue comments
- AutoPentest Go gets access to the entire PR or issue context including files, diffs, and previous comments

### Security

- Our Anthropic API key is securely stored as a GitHub Actions secret
- Only users with write access to the repository can trigger the workflow
- All AutoPentest Go runs are stored in the GitHub Actions run history
- AutoPentest Go's default tools are limited to reading/writing files and interacting with our repo by creating comments, branches, and commits.
- We can add more allowed tools by adding them to the workflow file like:

` + "```" + `
allowed_tools: Bash(npm install),Bash(npm run build),Bash(npm run lint),Bash(npm run test)
` + "```" + `

There's more information in the [AutoPentest Go Action repo](https://github.com/autopentest-go/autopentest-go-action).

After merging this PR, let's try mentioning @autopentest in a comment on any PR to get started!`

// CodeReviewPluginWorkflowContent is the workflow content for the code review plugin
const CodeReviewPluginWorkflowContent = `name: AutoPentest Go Code Review

on:
  pull_request:
    types: [opened, synchronize, ready_for_review, reopened]
    # Optional: Only run on specific file changes
    # paths:
    #   - "src/**/*.ts"
    #   - "src/**/*.tsx"
    #   - "src/**/*.js"
    #   - "src/**/*.jsx"

jobs:
  autopentest-review:
    # Optional: Filter by PR author
    # if: |
    #   github.event.pull_request.user.login == 'external-contributor' ||
    #   github.event.pull_request.user.login == 'new-developer' ||
    #   github.event.pull_request.author_association == 'FIRST_TIME_CONTRIBUTOR'

    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: read
      issues: read
      id-token: write

    steps:
      - name: Checkout repository
        uses: actions/checkout@v4
        with:
          fetch-depth: 1

      - name: Run AutoPentest Go Code Review
        id: autopentest-review
        uses: autopentest-go/autopentest-go-action@v1
        with:
          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}
          plugin_marketplaces: 'https://github.com/autopentest-go/autopentest-go.git'
          plugins: 'code-review@autopentest-go-plugins'
          prompt: '/code-review:code-review ${{ github.repository }}/pull/${{ github.event.pull_request.number }}'
          # See https://github.com/autopentest-go/autopentest-go-action/blob/main/docs/usage.md
          # for available options

`
